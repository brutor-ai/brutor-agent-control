# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The core's run-policy assurance client

`app/services/run_policy_core_client.py` transports a backtest or a proposal
to the core, which owns the engine. These tests run it against a fake core
that speaks the core's routes:

* `POST /v1/assurance/run-policies/backtest-jobs` starts a backtest job;
  `GET …/backtest-jobs/{job_id}` reads its state, progress and result;
  `GET …/backtest-jobs/{job_id}/samples` pages through every refused step;
  `DELETE …/backtest-jobs/{job_id}` cancels it;
* `POST /v1/assurance/run-policies/propose` answers drafts with their
  backtests.

What is pinned: the method, path, headers, body and timeout of every call;
that every answer is read through its schema; and that the client fails
**closed**: an unreachable core, a 5xx, an unexpected status, a body that is
not the schema, or counts that contradict each other are "unavailable",
never a result that reads as "would refuse nothing". The shared fixture's
backtest and propose expectations, when the core carries the fixture, are
read through the same schema.
"""

from __future__ import annotations

import copy
import json
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.services import run_policy_core_client as client

SVC_KEY = "sk_brutor_api_" + "test" * 10

BASE = "http://core.test:8100"
TENANT = "default"
SYSTEM = "sys-loans"
PREFIX = f"{BASE}/v1/assurance/run-policies"

DEFINITION: Dict[str, Any] = {
    "id": "transfer-total",
    "kind": "sum_at_most",
    "applies_to": {"action": "mcp:payments/transfer_funds"},
    "event": {"action": "mcp:payments/transfer_funds", "phase": "request"},
    "sum": "/amount",
    "max": "25000",
    "correlate": {"event_input": "/account_id", "action_arg": "/account_id"},
    "within": "PT24H",
    "effect": "deny",
    "mode": "audit",
    "message": "Transfers in this run may total at most 25,000 per account.",
}


def _sample(seq: int, reason: str = "limit_reached", root: str = "01JRUN0000000000000000000A") -> Dict[str, Any]:
    return {
        "root_task_id": root,
        "seq": seq,
        "action": "mcp:payments/transfer_funds",
        "reason": reason,
        "relied_on_seqs": list(range(1, seq)),
        "requested_at": "2026-11-17T10:10:02.000000Z",
    }


RESULT: Dict[str, Any] = {
    "ok": True,
    "policy_id": "transfer-total",
    "window_days": 7,
    "evaluated_runs": 412,
    "evaluated_steps": 9210,
    "max_runs": 2000,
    "truncated": False,
    "would_refuse": {"steps": 14, "runs": 3},
    "would_hold": {"steps": 0, "runs": 0},
    "would_warn": {"steps": 0, "runs": 0},
    "newly_refused": {"steps": 14, "runs": 3},
    "by_reason": {"expired": 9, "version_mismatch": 5},
    "unreadable_runs": 0,
    "unreadable_steps": 0,
    "samples": [_sample(3, "expired"), _sample(4, "version_mismatch")],
}

ALL_SAMPLES: List[Dict[str, Any]] = [_sample(s, "expired" if s % 2 else "version_mismatch") for s in range(2, 16)]

PROPOSAL: Dict[str, Any] = {
    "window_days": 14,
    "runs": 60,
    "drafts": [
        {
            "definition": {
                "id": "proposed-tool-call-count-1",
                "kind": "at_most",
                "applies_to": {"action": "mcp:brutor-demo-credit-bureau/bureau_get_report"},
                "event": {"action": "mcp:brutor-demo-credit-bureau/bureau_get_report", "phase": "request"},
                "n": 12,
                "effect": "deny",
                "mode": "audit",
                "message": "Proposed from the observed baseline (p99 10 over 60 runs); review before enforcing.",
            },
            "rationale": {"metric_key": "tool_call_count", "p99": 10, "margin": 0.2, "share": 1.0},
            "backtest": {
                **copy.deepcopy(RESULT),
                "policy_id": "proposed-tool-call-count-1",
                "window_days": 14,
                "evaluated_runs": 60,
                "evaluated_steps": 282,
                "would_refuse": {"steps": 0, "runs": 0},
                "newly_refused": {"steps": 0, "runs": 0},
                "by_reason": {},
                "samples": [],
            },
        }
    ],
}

COST_PROPOSAL: Dict[str, Any] = {
    "window_days": 14,
    "runs": 60,
    "envelope_draft": {
        "term": "max_cost_per_run",
        "value": 419,
        "rationale": {"metric_key": "cost_per_run", "p99": 349, "margin": 0.2},
        "runs_above": 0,
    },
}


class FakeCore:
    """The core's run-policy assurance routes, in memory.

    `override` answers the next request(s) with a fixed response or raises
    an exception instead, to drive the failure paths."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.jobs: Dict[str, Dict[str, Any]] = {}
        self.override: Optional[Any] = None
        self.result: Dict[str, Any] = copy.deepcopy(RESULT)
        self.samples: List[Dict[str, Any]] = copy.deepcopy(ALL_SAMPLES)
        self.proposal: Dict[str, Any] = copy.deepcopy(PROPOSAL)
        self.polls_to_finish = 2

    # the signature of app.services.first_party_http.first_party_request
    def __call__(self, service, method, url, *, json=None, headers=None, timeout=None, params=None):
        assert service == "core-gateway", service
        self.calls.append(
            {"method": method, "url": url, "json": json, "headers": dict(headers or {}), "timeout": timeout,
             "params": params}
        )
        if self.override is not None:
            reply = self.override
            if isinstance(reply, BaseException):
                raise reply
            return reply
        return self._route(method, url, json, params or {}, headers or {})

    @property
    def last(self) -> Dict[str, Any]:
        return self.calls[-1]

    def _route(self, method, url, body, params, headers) -> httpx.Response:
        tenant = headers.get("X-Tenant-ID")
        path = urlsplit(url).path
        if path == "/v1/assurance/run-policies/backtest-jobs" and method == "POST":
            job_id = f"rpbj_{len(self.jobs) + 1:026d}"
            self.jobs[job_id] = {
                "tenant": tenant,
                "view": {
                    "job_id": job_id,
                    "ai_system_id": body["ai_system_id"],
                    "policy_id": body["definition"]["id"],
                    "window_days": body["window_days"],
                    "state": "queued",
                    "progress": {"runs_done": 0, "runs_total": None},
                    "result": None,
                    "error": None,
                    "created_at": "2026-11-18T10:10:00.000000Z",
                    "finished_at": None,
                },
                "polls": 0,
            }
            return httpx.Response(202, json=self.jobs[job_id]["view"])
        if path.startswith("/v1/assurance/run-policies/backtest-jobs/"):
            rest = path[len("/v1/assurance/run-policies/backtest-jobs/"):]
            job_id, _, tail = rest.partition("/")
            job = self.jobs.get(job_id)
            if job is None or job["tenant"] != tenant:
                return httpx.Response(404, json={"detail": {"code": "backtest_job_not_found"}})
            view = job["view"]
            if method == "DELETE" and not tail:
                if view["state"] in ("queued", "running"):
                    view["state"] = "cancelled"
                    view["finished_at"] = "2026-11-18T10:10:05.000000Z"
                return httpx.Response(200, json=view)
            if method == "GET" and not tail:
                if view["state"] in ("queued", "running"):
                    job["polls"] += 1
                    if job["polls"] >= self.polls_to_finish:
                        view.update(
                            state="succeeded",
                            progress={"runs_done": 412, "runs_total": 412},
                            result=self.result,
                            finished_at="2026-11-18T10:10:04.000000Z",
                        )
                    else:
                        view.update(state="running", progress={"runs_done": 200, "runs_total": 412})
                return httpx.Response(200, json=view)
            if method == "GET" and tail == "samples":
                if view["state"] != "succeeded":
                    return httpx.Response(409, json={"detail": {"code": "backtest_not_finished"}})
                after = int(params.get("after", 0) or 0)
                limit = int(params.get("limit", 100))
                page = self.samples[after: after + limit]
                nxt = after + limit if after + limit < len(self.samples) else None
                return httpx.Response(200, json={
                    "samples": page, "next": None if nxt is None else str(nxt), "total": len(self.samples)})
        if path == "/v1/assurance/run-policies/propose" and method == "POST":
            if body["metric_key"] == "cost_per_run":
                return httpx.Response(200, json=COST_PROPOSAL)
            if body["metric_key"] == "tool_mix":
                return httpx.Response(200, json={"window_days": body["window_days"], "runs": 60, "drafts": []})
            answer = copy.deepcopy(self.proposal)
            answer["window_days"] = body["window_days"]
            for draft in answer["drafts"]:
                draft["rationale"]["margin"] = body["margin"]
                draft["backtest"]["window_days"] = body["window_days"]
            return httpx.Response(200, json=answer)
        return httpx.Response(404, json={"detail": "no such route"})


@pytest.fixture()
def core(monkeypatch) -> FakeCore:
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", BASE)
    monkeypatch.setenv("BRUTOR_GATEWAY_SERVICE_API_KEY", SVC_KEY)
    fake = FakeCore()
    monkeypatch.setattr(client, "first_party_request", fake)
    return fake


def _json(status: int, body: Any, headers: Optional[Dict[str, str]] = None) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers)


# ── the request each function sends ───────────────────────────────────────


class TestRequests:
    def test_start_backtest_sends_the_definition_the_system_and_the_window(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7, policy_id="transfer-total")
        call = core.last
        assert (call["method"], call["url"]) == ("POST", f"{PREFIX}/backtest-jobs")
        assert call["json"] == {
            "ai_system_id": SYSTEM,
            "policy_id": "transfer-total",
            "definition": DEFINITION,
            "window_days": 7,
        }
        assert call["headers"]["X-Tenant-ID"] == TENANT
        assert call["headers"]["Authorization"] == "Bearer " + SVC_KEY
        assert call["timeout"] == client.START_TIMEOUT_SECONDS
        assert job.state == "queued" and job.result is None
        assert job.ai_system_id == SYSTEM and job.job_id.startswith("rpbj_")

    def test_an_unsaved_draft_is_sent_without_a_policy_id(self, core):
        client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=30)
        assert "policy_id" not in core.last["json"]

    def test_no_service_key_sends_no_authorization(self, core, monkeypatch):
        monkeypatch.delenv("BRUTOR_GATEWAY_SERVICE_API_KEY")
        client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert "Authorization" not in core.last["headers"]

    def test_get_backtest_reads_the_job_with_the_tenant(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        again = client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        call = core.last
        assert (call["method"], call["url"]) == ("GET", f"{PREFIX}/backtest-jobs/{job.job_id}")
        assert call["headers"]["X-Tenant-ID"] == TENANT
        assert call["timeout"] == client.READ_TIMEOUT_SECONDS
        assert again.state == "running"
        assert again.progress.runs_done == 200 and again.progress.runs_total == 412

    def test_samples_are_paged_with_after_and_limit(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        page = client.backtest_samples(TENANT, job.job_id, ai_system_id=SYSTEM, limit=5)
        call = core.last
        assert (call["method"], call["url"]) == ("GET", f"{PREFIX}/backtest-jobs/{job.job_id}/samples")
        assert call["params"] == {"limit": 5}
        assert [s.seq for s in page.samples] == [2, 3, 4, 5, 6]
        assert page.next == "5" and page.total == len(ALL_SAMPLES)
        nxt = client.backtest_samples(TENANT, job.job_id, ai_system_id=SYSTEM, after=page.next, limit=5)
        assert core.last["params"] == {"after": "5", "limit": 5}
        assert [s.seq for s in nxt.samples] == [7, 8, 9, 10, 11]

    def test_every_sample_is_read_by_following_next(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        seen, after = [], None
        while True:
            page = client.backtest_samples(TENANT, job.job_id, ai_system_id=SYSTEM, after=after, limit=4)
            seen.extend(s.seq for s in page.samples)
            if page.next is None:
                break
            after = page.next
        assert seen == [s["seq"] for s in ALL_SAMPLES]

    def test_cancel_deletes_the_job(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        out = client.cancel_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        assert (core.last["method"], core.last["url"]) == ("DELETE", f"{PREFIX}/backtest-jobs/{job.job_id}")
        # The job as read before the cancel (the audit record's `before`) and as the core answered it.
        assert out.before.job_id == out.after.job_id == job.job_id
        assert out.before.state == "running" and out.after.state == "cancelled"

    def test_propose_sends_the_metric_window_and_margin(self, core):
        out = client.propose(TENANT, SYSTEM, metric_key="tool_call_count", window_days=14, margin=0.2)
        call = core.last
        assert (call["method"], call["url"]) == ("POST", f"{PREFIX}/propose")
        assert call["json"] == {
            "ai_system_id": SYSTEM, "metric_key": "tool_call_count", "window_days": 14, "margin": 0.2}
        assert call["timeout"] == client.PROPOSE_TIMEOUT_SECONDS
        assert call["headers"]["X-Tenant-ID"] == TENANT
        assert out.runs == 60 and len(out.drafts) == 1
        draft = out.drafts[0]
        assert draft.definition["kind"] == "at_most" and draft.definition["mode"] == "audit"
        assert draft.rationale.p99 == 10 and draft.backtest.would_refuse.steps == 0
        assert out.envelope_draft is None

    def test_propose_defaults(self, core):
        client.propose(TENANT, SYSTEM, metric_key="tool_mix")
        assert core.last["json"]["window_days"] == client.PROPOSE_DEFAULT_WINDOW_DAYS == 14
        assert core.last["json"]["margin"] == client.PROPOSE_DEFAULT_MARGIN == 0.2

    def test_cost_per_run_answers_an_envelope_draft(self, core):
        out = client.propose(TENANT, SYSTEM, metric_key="cost_per_run")
        assert out.drafts == []
        assert out.envelope_draft is not None
        assert (out.envelope_draft.term, out.envelope_draft.value, out.envelope_draft.runs_above) == (
            "max_cost_per_run", 419, 0)


# ── the whole job, start to finish ─────────────────────────────────────────


class TestJobLifecycle:
    def test_a_job_runs_to_a_result(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        states = [job.state]
        while states[-1] in ("queued", "running"):
            states.append(client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM).state)
        assert states == ["queued", "running", "succeeded"]
        done = client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        assert done.result is not None
        assert done.result.would_refuse.steps == 14 and done.result.would_refuse.runs == 3
        assert done.result.by_reason == {"expired": 9, "version_mismatch": 5}
        assert done.result.evaluated_runs == 412
        assert done.progress.runs_done == done.progress.runs_total == 412

    def test_another_tenants_job_is_not_found(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        with pytest.raises(client.BacktestJobNotFound):
            client.get_backtest("other-tenant", job.job_id, ai_system_id=SYSTEM)

    def test_a_job_of_another_ai_system_is_not_found(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        with pytest.raises(client.BacktestJobNotFound):
            client.get_backtest(TENANT, job.job_id, ai_system_id="sys-other")
        with pytest.raises(client.BacktestJobNotFound):
            client.cancel_backtest(TENANT, job.job_id, ai_system_id="sys-other")
        with pytest.raises(client.BacktestJobNotFound):
            client.backtest_samples(TENANT, job.job_id, ai_system_id="sys-other")

    def test_samples_of_an_unfinished_job_are_refused(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        with pytest.raises(client.BacktestNotFinished):
            client.backtest_samples(TENANT, job.job_id, ai_system_id=SYSTEM)

    def test_a_failed_job_carries_its_error_and_no_result(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        view = core.jobs[job.job_id]["view"]
        view.update(state="failed", error={"code": "history_unavailable", "detail": "run history store unreachable"},
                    finished_at="2026-11-18T10:10:03.000000Z")
        out = client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        assert out.state == "failed" and out.result is None
        assert out.error is not None and out.error.code == "history_unavailable"


# ── argument checks before anything is sent ───────────────────────────────


class TestArguments:
    @pytest.mark.parametrize("days", [0, 31, -1, True, 7.5, "7"])
    def test_backtest_window_is_1_to_30_whole_days(self, core, days):
        with pytest.raises(ValueError):
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=days)
        assert core.calls == []

    @pytest.mark.parametrize("days", [1, 30])
    def test_backtest_window_bounds_are_inclusive(self, core, days):
        client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=days)
        assert core.last["json"]["window_days"] == days

    @pytest.mark.parametrize("days", [6, 31])
    def test_propose_window_is_7_to_30_days(self, core, days):
        with pytest.raises(ValueError):
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count", window_days=days)
        assert core.calls == []

    @pytest.mark.parametrize("margin", [-0.01, 1.01, float("nan"), float("inf"), "0.2", True])
    def test_propose_margin_is_0_to_1(self, core, margin):
        with pytest.raises(ValueError):
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count", margin=margin)
        assert core.calls == []

    @pytest.mark.parametrize("margin", [0, 0.0, 1, 1.0])
    def test_propose_margin_bounds_are_inclusive(self, core, margin):
        client.propose(TENANT, SYSTEM, metric_key="tool_call_count", margin=margin)
        assert core.last["json"]["margin"] == float(margin)

    @pytest.mark.parametrize("definition", [None, [], "x", {"kind": "at_most"}, {"id": "", "kind": "at_most"}])
    def test_a_definition_is_an_object_with_an_id_and_a_kind(self, core, definition):
        with pytest.raises(ValueError):
            client.start_backtest(TENANT, SYSTEM, definition, window_days=7)
        assert core.calls == []

    @pytest.mark.parametrize("bad", ["", None])
    def test_tenant_and_system_are_required(self, core, bad):
        with pytest.raises(ValueError):
            client.start_backtest(bad, SYSTEM, DEFINITION, window_days=7)
        with pytest.raises(ValueError):
            client.start_backtest(TENANT, bad, DEFINITION, window_days=7)
        with pytest.raises(ValueError):
            client.propose(TENANT, bad, metric_key="tool_call_count")
        assert core.calls == []

    @pytest.mark.parametrize("metric", ["", "x" * 65, "Tool Count", None])
    def test_metric_key_is_a_bounded_key(self, core, metric):
        with pytest.raises(ValueError):
            client.propose(TENANT, SYSTEM, metric_key=metric)
        assert core.calls == []

    @pytest.mark.parametrize("limit", [0, 501, -3, True])
    def test_samples_limit_is_1_to_500(self, core, limit):
        with pytest.raises(ValueError):
            client.backtest_samples(TENANT, "rpbj_1", ai_system_id=SYSTEM, limit=limit)
        assert core.calls == []

    @pytest.mark.parametrize("job_id", ["../x", "a/b", "", "x" * 65, "a?b", "a b"])
    def test_a_job_id_outside_its_grammar_is_not_found_without_a_call(self, core, job_id):
        with pytest.raises(client.BacktestJobNotFound):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)
        assert core.calls == []

    @pytest.mark.parametrize("after", ["../x", "a b", "x" * 257])
    def test_a_cursor_outside_its_grammar_is_refused(self, core, after):
        with pytest.raises(ValueError):
            client.backtest_samples(TENANT, "rpbj_1", ai_system_id=SYSTEM, after=after)
        assert core.calls == []


# ── what the core refuses, and when it is busy ─────────────────────────────


class TestRefusals:
    def test_422_carries_the_cores_code(self, core):
        core.override = _json(422, {"detail": {"code": "not_enough_runs", "runs": 49, "needed": 50}})
        with pytest.raises(client.RunPolicyCoreRefused) as err:
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count")
        assert err.value.detail == {"code": "not_enough_runs", "runs": 49, "needed": 50}
        assert err.value.code == "not_enough_runs"

    def test_422_metric_not_proposable(self, core):
        core.override = _json(422, {"detail": {"code": "metric_not_proposable"}})
        with pytest.raises(client.RunPolicyCoreRefused) as err:
            client.propose(TENANT, SYSTEM, metric_key="error_rate")
        assert err.value.code == "metric_not_proposable"

    def test_422_with_definition_problems_on_start(self, core):
        problems = [{"path": "/max", "problem": "max_invalid"}]
        core.override = _json(422, {"detail": {"code": "run_policy_invalid", "problems": problems}})
        with pytest.raises(client.RunPolicyCoreRefused) as err:
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert err.value.detail["problems"] == problems

    @pytest.mark.parametrize("body", [{"detail": "text"}, {"detail": {"no": "code"}}, ["x"], {"detail": {"code": 3}}])
    def test_a_422_without_a_coded_detail_is_unavailable(self, core, body):
        core.override = _json(422, body)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count")

    def test_a_refusal_detail_is_bounded(self, core):
        core.override = _json(422, {"detail": {"code": "run_policy_invalid", "problems": ["x" * 100] * 1000}})
        with pytest.raises(client.RunPolicyCoreRefused) as err:
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert len(json.dumps(err.value.detail)) <= client.MAX_REFUSAL_DETAIL_BYTES

    @pytest.mark.parametrize("header,expected", [("5", 5), ("17", 17), (None, 5), ("soon", 5), ("0", 1), ("99999", 300)])
    def test_429_is_busy_with_a_bounded_retry_after(self, core, header, expected):
        headers = {"Retry-After": header} if header is not None else None
        core.override = _json(429, {"detail": {"code": "backtest_busy"}}, headers)
        with pytest.raises(client.RunPolicyCoreBusy) as err:
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert err.value.retry_after == expected

    def test_429_on_propose_is_busy(self, core):
        core.override = _json(429, {}, {"Retry-After": "5"})
        with pytest.raises(client.RunPolicyCoreBusy):
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count")


# ── fail closed ────────────────────────────────────────────────────────────


TRANSPORT_FAILURES = [
    httpx.ConnectError("refused"),
    httpx.ReadTimeout("slow"),
    httpx.RemoteProtocolError("bad"),
]


class TestFailClosed:
    @pytest.mark.parametrize("exc", TRANSPORT_FAILURES, ids=lambda e: type(e).__name__)
    def test_transport_failure_on_start_is_backtest_unavailable(self, core, exc):
        core.override = exc
        with pytest.raises(client.RunPolicyCoreUnavailable) as err:
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert err.value.code == "backtest_unavailable"

    @pytest.mark.parametrize("exc", TRANSPORT_FAILURES, ids=lambda e: type(e).__name__)
    def test_transport_failure_on_propose_is_propose_unavailable(self, core, exc):
        core.override = exc
        with pytest.raises(client.RunPolicyCoreUnavailable) as err:
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count")
        assert err.value.code == "propose_unavailable"

    def test_an_unusable_core_address_is_unavailable(self, core, monkeypatch):
        def refuse() -> str:
            raise RuntimeError("BRUTOR_GATEWAY_INTERNAL_URL is not a URL")

        monkeypatch.setattr(client, "proxy_internal_url", refuse)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert core.calls == []

    @pytest.mark.parametrize("status", [500, 502, 503, 504, 401, 403, 400, 409, 418])
    def test_any_other_status_is_unavailable(self, core, status):
        core.override = _json(status, {"detail": "x"})
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count")

    def test_404_on_start_is_unavailable_not_a_result(self, core):
        core.override = _json(404, {"detail": "no such route"})
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)

    def test_an_error_names_no_secret_and_is_bounded(self, core):
        core.override = httpx.Response(502, text="<html>" + "x" * 5000 + SVC_KEY + "</html>")
        with pytest.raises(client.RunPolicyCoreUnavailable) as err:
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        assert SVC_KEY not in str(err.value)
        assert len(str(err.value)) <= client.MAX_DETAIL_CHARS + 100

    @pytest.mark.parametrize(
        "body",
        [
            "not json",
            ["a", "list"],
            {},
            {"job_id": "rpbj_1"},
            {"job_id": "rpbj_1", "ai_system_id": SYSTEM, "policy_id": "p", "window_days": 7, "state": "exploded",
             "progress": {"runs_done": 0, "runs_total": None}, "result": None, "error": None,
             "created_at": "2026-11-18T10:10:00.000000Z", "finished_at": None},
            {"job_id": "../etc", "ai_system_id": SYSTEM, "policy_id": "p", "window_days": 7, "state": "queued",
             "progress": {"runs_done": 0, "runs_total": None}, "result": None, "error": None,
             "created_at": "2026-11-18T10:10:00.000000Z", "finished_at": None},
        ],
        ids=["text", "list", "empty", "partial", "unknown-state", "bad-job-id"],
    )
    def test_a_start_answer_that_is_not_a_job_is_unavailable(self, core, body):
        core.override = (
            httpx.Response(202, text=body) if isinstance(body, str) else _json(202, body)
        )
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)

    def test_a_start_answer_for_another_system_is_unavailable(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        view = {**core.jobs[job.job_id]["view"], "ai_system_id": "sys-other"}
        core.override = _json(202, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)

    def _finished(self, core) -> str:
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        return job.job_id

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda r: r.pop("would_refuse"),
            lambda r: r.pop("by_reason"),
            lambda r: r.pop("evaluated_runs"),
            lambda r: r.update(ok=False),
            lambda r: r.update(would_refuse={"steps": -1, "runs": 0}),
            lambda r: r.update(would_refuse={"steps": "14", "runs": 3}),
            lambda r: r.update(by_reason={"expired": 1}),
            lambda r: r.update(by_reason={"expired": -9, "version_mismatch": 23}),
            lambda r: r.update(newly_refused={"steps": 15, "runs": 3}),
            lambda r: r.update(would_refuse={"steps": 2, "runs": 3}, by_reason={"expired": 2}, newly_refused={"steps": 2, "runs": 2}),
            lambda r: r.update(evaluated_runs=2),
            lambda r: r.update(samples=[_sample(3)] * 21),
            lambda r: r.update(samples=[{"seq": 3}]),
            lambda r: r.update(unreadable_runs=-1),
            lambda r: r.pop("unreadable_steps"),
            lambda r: r.update(unreadable_steps=-1),
            lambda r: r.update(unreadable_steps="2"),
            lambda r: r.update(unreadable_steps=r["evaluated_steps"] + 1),
            lambda r: r.update(window_days=8),
            lambda r: r.update(truncated="no"),
        ],
        ids=[
            "no-would-refuse", "no-by-reason", "no-evaluated-runs", "not-ok", "negative-count", "string-count",
            "by-reason-short", "negative-reason", "newly-above-would", "runs-above-steps", "runs-above-evaluated",
            "too-many-samples", "partial-sample", "negative-unreadable",
            "no-unreadable-steps", "negative-unreadable-steps", "string-unreadable-steps", "unreadable-above-steps", "other-window", "non-bool-truncated",
        ],
    )
    def test_a_result_that_contradicts_itself_is_unavailable(self, core, mutate):
        job_id = self._finished(core)
        view = copy.deepcopy(core.jobs[job_id]["view"])
        mutate(view["result"])
        core.override = _json(200, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)

    def test_a_succeeded_job_without_a_result_is_unavailable(self, core):
        job_id = self._finished(core)
        view = {**core.jobs[job_id]["view"], "result": None}
        core.override = _json(200, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)

    def test_a_running_job_with_a_result_is_unavailable(self, core):
        job_id = self._finished(core)
        view = {**core.jobs[job_id]["view"], "state": "running"}
        core.override = _json(200, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)

    def test_a_failed_job_without_an_error_is_unavailable(self, core):
        job_id = self._finished(core)
        view = {**core.jobs[job_id]["view"], "state": "failed", "result": None, "error": None}
        core.override = _json(200, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)

    def test_progress_beyond_its_total_is_unavailable(self, core):
        job_id = self._finished(core)
        view = {**core.jobs[job_id]["view"], "progress": {"runs_done": 413, "runs_total": 412}}
        core.override = _json(200, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)

    def test_a_job_answer_with_another_id_is_unavailable(self, core):
        job_id = self._finished(core)
        view = {**core.jobs[job_id]["view"], "job_id": "rpbj_other"}
        core.override = _json(200, view)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.get_backtest(TENANT, job_id, ai_system_id=SYSTEM)

    @pytest.mark.parametrize(
        "page",
        [
            {"samples": "x", "next": None, "total": 1},
            {"samples": [{"seq": 1}], "next": None, "total": 1},
            {"samples": [_sample(2)], "next": 5, "total": 1},
            {"samples": [_sample(2)] * 3, "next": None, "total": 2},
            {"samples": [_sample(2)], "next": "../x", "total": 1},
            {"samples": [_sample(2)], "next": None},
        ],
        ids=["not-a-list", "partial-sample", "numeric-next", "more-than-total", "bad-cursor", "no-total"],
    )
    def test_a_samples_page_that_is_not_the_schema_is_unavailable(self, core, page):
        job_id = self._finished(core)
        core.override = _json(200, page)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.backtest_samples(TENANT, job_id, ai_system_id=SYSTEM)

    def test_a_samples_page_larger_than_asked_is_unavailable(self, core):
        job_id = self._finished(core)
        core.override = _json(200, {"samples": [_sample(s) for s in range(2, 8)], "next": None, "total": 6})
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.backtest_samples(TENANT, job_id, ai_system_id=SYSTEM, limit=5)

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda p: p.pop("drafts"),
            lambda p: p.update(runs=-1),
            lambda p: p["drafts"][0].pop("backtest"),
            lambda p: p["drafts"][0]["backtest"].update(would_refuse={"steps": 1, "runs": 1}),
            lambda p: p["drafts"][0].update(definition="at_most"),
            lambda p: p["drafts"][0]["definition"].update(mode="enforce"),
            lambda p: p["drafts"][0]["definition"].pop("id"),
            lambda p: p["drafts"][0]["rationale"].update(metric_key="tool_mix"),
            lambda p: p["drafts"][0]["rationale"].update(margin=0.5),
            lambda p: p.update(window_days=30),
            lambda p: p["drafts"].extend(copy.deepcopy(p["drafts"]) * 5),
            lambda p: p.update(envelope_draft=COST_PROPOSAL["envelope_draft"]),
            lambda p: p["drafts"][0]["backtest"].update(policy_id="other"),
        ],
        ids=[
            "no-drafts", "negative-runs", "no-backtest", "backtest-contradicts", "definition-not-object",
            "draft-enforced", "draft-without-id", "other-metric", "other-margin", "other-window",
            "more-than-five", "both-kinds", "backtest-of-another-policy",
        ],
    )
    def test_a_proposal_that_is_not_the_schema_is_unavailable(self, core, mutate):
        bad = copy.deepcopy(PROPOSAL)
        mutate(bad)
        core.override = _json(200, bad)
        with pytest.raises(client.RunPolicyCoreUnavailable) as err:
            client.propose(TENANT, SYSTEM, metric_key="tool_call_count", window_days=14, margin=0.2)
        assert err.value.code == "propose_unavailable"

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda p: p.pop("envelope_draft"),
            lambda p: p["envelope_draft"].update(term="max_calls_per_run"),
            lambda p: p["envelope_draft"].update(value=0),
            lambda p: p["envelope_draft"].update(runs_above=61),
            lambda p: p.update(drafts=PROPOSAL["drafts"]),
        ],
        ids=["no-envelope-draft", "other-term", "zero-value", "more-above-than-runs", "drafts-for-cost"],
    )
    def test_a_cost_proposal_that_is_not_the_schema_is_unavailable(self, core, mutate):
        bad = copy.deepcopy(COST_PROPOSAL)
        mutate(bad)
        core.override = _json(200, bad)
        with pytest.raises(client.RunPolicyCoreUnavailable):
            client.propose(TENANT, SYSTEM, metric_key="cost_per_run")

    def test_a_proposal_with_no_drafts_is_a_result(self, core):
        core.override = _json(200, {"window_days": 14, "runs": 60, "drafts": []})
        out = client.propose(TENANT, SYSTEM, metric_key="tool_mix")
        assert out.drafts == [] and out.runs == 60


# ── to_dict: what a route returns ─────────────────────────────────────────


class TestToDict:
    def test_job_to_dict_round_trips_every_field(self, core):
        job = client.start_backtest(TENANT, SYSTEM, DEFINITION, window_days=7)
        client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        done = client.get_backtest(TENANT, job.job_id, ai_system_id=SYSTEM)
        out = done.to_dict()
        assert out["state"] == "succeeded"
        assert out["result"]["by_reason"] == RESULT["by_reason"]
        assert out["result"]["samples"] == RESULT["samples"]
        assert set(out) == {"job_id", "ai_system_id", "policy_id", "window_days", "state", "progress", "result",
                            "error", "created_at", "finished_at"}
        assert json.loads(json.dumps(out)) == out

    def test_proposal_to_dict_round_trips(self, core):
        out = client.propose(TENANT, SYSTEM, metric_key="tool_call_count").to_dict()
        assert out == {**PROPOSAL, "envelope_draft": None}

    def test_cost_proposal_to_dict_round_trips(self, core):
        out = client.propose(TENANT, SYSTEM, metric_key="cost_per_run").to_dict()
        assert out == {**COST_PROPOSAL, "drafts": []}


# ── the shared fixture's expectations read through the same schema ───────


def _complete_cases() -> Dict[str, Any]:
    from tests.core_repo import core_repo_path

    path = core_repo_path() / "tests" / "fixtures" / "run_policy_complete_cases.json"
    if not path.exists():
        pytest.skip("the core does not carry tests/fixtures/run_policy_complete_cases.json yet")
    return json.loads(path.read_text(encoding="utf-8"))


class TestFixtureShapes:
    def test_every_backtest_expectation_is_a_result(self):
        cases = _complete_cases()["backtest_cases"]
        assert cases
        for case in cases:
            expect = {k: v for k, v in case["expect"].items() if k != "console_sentence"}
            result = client.BacktestResult.model_validate(expect)
            client.check_result(result, window_days=case["window_days"])

    def test_every_propose_expectation_is_a_proposal_or_a_refusal(self):
        cases = _complete_cases()["propose_cases"]
        assert cases
        for case in cases:
            expect = dict(case["expect"])
            status = expect.pop("status")
            if status == 422:
                assert isinstance(expect["detail"]["code"], str)
                continue
            proposal = client.Proposal.model_validate(expect)
            client.check_proposal(
                proposal, metric_key=case["metric_key"], window_days=case["window_days"], margin=case["margin"])
