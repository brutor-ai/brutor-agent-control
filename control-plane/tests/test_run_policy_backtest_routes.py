# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The backtest job and propose routes of an AI System, over HTTP.

The core judges; these routes validate, authorise and transport:

* `POST .../run-policies/{policy_id}/backtest` (the stored policy, or the
  body's `definition` in its place) and `POST .../run-policies/backtest` (an
  unsaved draft) answer `202` with the queued job. A definition is validated
  as at save first (`422 run_policy_invalid`, nothing sent to the core), and
  the core receives the rule as it would be stored.
* The job, a page of its samples and its cancellation are read through the
  client: another AI System's job is `404 backtest_job_not_found`, a job
  without a result has no samples (`409 backtest_not_finished`), a busy core
  is `429` with `Retry-After`, the core's own refusals pass through, and a
  core that cannot be read or believed is `503 backtest_unavailable`, never
  "would refuse nothing".
* Starting and reading a backtest need `run_policy:read`; cancelling one and
  proposing policies need `run_policy:manage`.
* Starting and cancelling a job change state in the core (a job holds one of
  the tenant's backtest slots): each files one admin audit record, a refused
  one none, and a start whose record cannot be committed is cancelled again.
"""

from __future__ import annotations

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.admin import TenantAdminAuditLog
from app.services import admin_audit
from app.services import run_policy_core_client as client
from tests.test_run_policy_routes import FORBID, RULE, _system, _url, _with_extractor, h, published  # noqa: F401

JOB = {
    "job_id": "rpbj_01JD0000000000000000000000", "ai_system_id": "", "policy_id": "", "window_days": 7,
    "state": "queued", "progress": {"runs_done": 0, "runs_total": None}, "result": None, "error": None,
    "created_at": "2026-11-18T10:10:00.000000Z", "finished_at": None,
}
RESULT = {
    "ok": True, "policy_id": "", "window_days": 7, "evaluated_runs": 2, "evaluated_steps": 6, "max_runs": 2000,
    "truncated": False, "would_refuse": {"steps": 2, "runs": 1}, "would_hold": {"steps": 0, "runs": 0},
    "would_warn": {"steps": 0, "runs": 0}, "newly_refused": {"steps": 1, "runs": 1},
    "by_reason": {"outside_window": 2}, "unreadable_runs": 0, "unreadable_steps": 1,
    "samples": [{"root_task_id": "run-1", "seq": 3, "action": "mcp:bureau/get_report", "reason": "outside_window",
                 "relied_on_seqs": [], "requested_at": "2026-11-17T10:00:00.000000Z"}],
}


def _job(system, policy, **over):
    return client.BacktestJob(**{**JOB, "ai_system_id": system, "policy_id": policy, **over})


class Core:
    """A stand-in core: records what the routes send and answers or raises as told."""

    def __init__(self):
        self.calls = []
        self.raises = None

    def _go(self, name, *args, **kw):
        self.calls.append((name, args, kw))
        if self.raises is not None:
            raise self.raises
        return getattr(self, f"answer_{name}")(*args, **kw)

    def answer_start_backtest(self, tenant, system, definition, *, window_days, policy_id=None):
        return _job(system, definition["id"], window_days=window_days)

    def answer_get_backtest(self, tenant, job_id, *, ai_system_id):
        return _job(ai_system_id, "p", job_id=job_id, state="succeeded", result={**RESULT, "policy_id": "p"},
                    progress={"runs_done": 2, "runs_total": 2}, finished_at="2026-11-18T10:11:00.000000Z")

    def answer_backtest_samples(self, tenant, job_id, *, ai_system_id, after=None, limit=100):
        return client.BacktestSamplesPage(samples=RESULT["samples"], next=None, total=2)

    def answer_cancel_backtest(self, tenant, job_id, *, ai_system_id):
        return client.BacktestCancellation(
            before=_job(ai_system_id, "p", job_id=job_id, state="running"),
            after=_job(ai_system_id, "p", job_id=job_id, state="cancelled", finished_at="2026-11-18T10:11:00.000000Z"),
        )

    def answer_propose(self, tenant, system, *, metric_key, window_days, margin):
        return client.Proposal(window_days=window_days, runs=60, drafts=[])


@pytest.fixture()
def core(monkeypatch):
    fake = Core()
    for name in ("start_backtest", "get_backtest", "backtest_samples", "cancel_backtest", "propose"):
        monkeypatch.setattr(client, name, lambda *a, _n=name, **k: fake._go(_n, *a, **k))
    return fake


def _saved(h, published):
    sid = _system(h)
    _with_extractor(h, sid)
    assert h.client.post(_url(sid, "run-policies"), json=RULE, headers=h.headers()).status_code == 201
    return sid


class TestStart:
    def test_a_stored_policy_is_backtested_as_stored(self, h, core, published):
        sid = _saved(h, published)
        r = h.client.post(_url(sid, "run-policies", RULE["id"], "backtest"), json={"window_days": 7},
                          headers=h.headers())
        assert r.status_code == 202, r.text
        assert r.json()["state"] == "queued" and r.json()["job_id"].startswith("rpbj_")
        (name, args, kw), = core.calls
        assert (name, args[:2], kw["window_days"], kw["policy_id"]) == ("start_backtest", ("t1", sid), 7, RULE["id"])
        sent = args[2]
        assert sent["id"] == RULE["id"] and sent["kind"] == "requires" and sent["mode"] == "audit"
        assert sent["within"] == "PT30M"

    def test_a_definition_replaces_the_stored_rule(self, h, core, published):
        sid = _saved(h, published)
        draft = {**RULE, "within": "PT10M"}
        r = h.client.post(_url(sid, "run-policies", RULE["id"], "backtest"),
                          json={"definition": draft, "window_days": 14}, headers=h.headers())
        assert r.status_code == 202, r.text
        assert core.calls[0][1][2]["within"] == "PT10M" and core.calls[0][2]["window_days"] == 14
        # Nothing was saved.
        stored = h.client.get(_url(sid, "run-policies", RULE["id"]), headers=h.headers()).json()
        assert stored["within"] == "PT30M"

    def test_an_unsaved_draft_is_backtested_on_its_own_route(self, h, core, published):
        sid = _system(h)
        r = h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": FORBID}, headers=h.headers())
        assert r.status_code == 202, r.text
        assert core.calls[0][2]["policy_id"] is None and core.calls[0][1][2]["id"] == FORBID["id"]
        assert h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()["policies"] == []

    def test_a_draft_without_a_definition_is_refused(self, h, core):
        r = h.client.post(_url(_system(h), "run-policies", "backtest"), json={}, headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "backtest_definition_required"
        assert core.calls == []

    def test_an_invalid_draft_is_refused_as_at_save_and_never_sent(self, h, core):
        r = h.client.post(_url(_system(h), "run-policies", "backtest"),
                          json={"definition": {**FORBID, "within": "PT25H"}}, headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "run_policy_invalid"
        assert {"path": "/within", "problem": "must be an ISO 8601 duration from PT1S to PT24H in hours, minutes and seconds"} \
            in r.json()["detail"]["problems"]
        assert core.calls == []

    def test_a_missing_stored_policy_is_404(self, h, core):
        r = h.client.post(_url(_system(h), "run-policies", "no-such-policy", "backtest"), json={},
                          headers=h.headers())
        assert r.status_code == 404 and r.json()["detail"]["code"] == "run_policy_not_found"

    @pytest.mark.parametrize("days", [0, 31, "7", None])
    def test_the_window_is_one_to_thirty_days(self, h, core, days):
        r = h.client.post(_url(_system(h), "run-policies", "backtest"),
                          json={"definition": FORBID, "window_days": days}, headers=h.headers())
        assert r.status_code == 422 and core.calls == []

    def test_an_unknown_member_is_refused(self, h, core):
        r = h.client.post(_url(_system(h), "run-policies", "backtest"),
                          json={"definition": FORBID, "colour": "red"}, headers=h.headers())
        assert r.status_code == 422 and core.calls == []

    def test_another_tenants_or_a_plain_group_is_404(self, h, core):
        other = _system(h, tenant="t2")
        assert h.client.post(_url(other, "run-policies", "backtest"), json={"definition": FORBID},
                             headers=h.headers()).status_code == 404


class TestReadAndCancel:
    def test_the_job_its_samples_and_its_cancellation(self, h, core):
        sid = _system(h)
        job = h.client.get(_url(sid, "run-policies", "backtest-jobs", "rpbj_x"), headers=h.headers())
        assert job.status_code == 200 and job.json()["state"] == "succeeded"
        assert job.json()["result"]["would_refuse"] == {"steps": 2, "runs": 1}
        assert job.json()["result"]["unreadable_steps"] == 1
        page = h.client.get(_url(sid, "run-policies", "backtest-jobs", "rpbj_x", "samples") + "?limit=5",
                            headers=h.headers())
        assert page.status_code == 200 and page.json()["total"] == 2 and page.json()["next"] is None
        assert core.calls[-1][2]["limit"] == 5
        gone = h.client.delete(_url(sid, "run-policies", "backtest-jobs", "rpbj_x"), headers=h.headers())
        assert gone.status_code == 200 and gone.json()["state"] == "cancelled"

    @pytest.mark.parametrize("query", ["?limit=0", "?limit=501", "?after=" + "a" * 257])
    def test_the_page_is_bounded(self, h, core, query):
        r = h.client.get(_url(_system(h), "run-policies", "backtest-jobs", "rpbj_x", "samples") + query,
                         headers=h.headers())
        assert r.status_code == 422 and core.calls == []

    def test_a_job_of_another_system_or_a_bad_id_is_404(self, h, core):
        core.raises = client.BacktestJobNotFound("no such backtest job")
        r = h.client.get(_url(_system(h), "run-policies", "backtest-jobs", "rpbj_x"), headers=h.headers())
        assert r.status_code == 404 and r.json()["detail"]["code"] == "backtest_job_not_found"
        core.raises = ValueError("job id")
        bad = h.client.delete(_url(_system(h), "run-policies", "backtest-jobs", "bad id!"), headers=h.headers())
        assert bad.status_code in (404, 422)

    def test_a_job_without_a_result_has_no_samples(self, h, core):
        core.raises = client.BacktestNotFinished("no result yet")
        r = h.client.get(_url(_system(h), "run-policies", "backtest-jobs", "rpbj_x", "samples"), headers=h.headers())
        assert r.status_code == 409 and r.json()["detail"]["code"] == "backtest_not_finished"


class TestTheCoreFailing:
    def _start(self, h):
        return h.client.post(_url(_system(h), "run-policies", "backtest"), json={"definition": FORBID},
                             headers=h.headers())

    def test_an_unreadable_core_is_503_never_an_empty_result(self, h, core):
        core.raises = client.RunPolicyCoreUnavailable(client.BACKTEST_UNAVAILABLE, "5xx")
        r = self._start(h)
        assert r.status_code == 503 and r.json()["detail"]["code"] == "backtest_unavailable"
        assert "would refuse" not in str(r.json())

    def test_a_busy_core_is_429_with_a_retry_after(self, h, core):
        core.raises = client.RunPolicyCoreBusy(5)
        r = self._start(h)
        assert r.status_code == 429 and r.headers["retry-after"] == "5"
        assert r.json()["detail"]["retry_after_seconds"] == 5

    def test_the_cores_own_refusal_passes_through(self, h, core):
        core.raises = client.RunPolicyCoreRefused({"code": "not_enough_runs", "runs": 12, "needed": 50})
        r = self._start(h)
        assert r.status_code == 422
        assert (r.json()["detail"]["code"], r.json()["detail"]["runs"], r.json()["detail"]["needed"]) == (
            "not_enough_runs", 12, 50)
        assert r.json()["detail"]["message"]


class TestPropose:
    def test_it_drafts_from_the_baseline_and_saves_nothing(self, h, core):
        sid = _system(h)
        r = h.client.post(_url(sid, "run-policies", "propose"), json={"metric_key": "tool_call_count"},
                          headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json() == {"window_days": 14, "runs": 60, "drafts": [], "envelope_draft": None}
        (name, args, kw), = core.calls
        assert (name, args, kw) == ("propose", ("t1", sid), {"metric_key": "tool_call_count", "window_days": 14,
                                                              "margin": 0.2})
        assert h.client.get(_url(sid, "run-policies"), headers=h.headers()).json()["policies"] == []

    def test_the_core_refuses_too_few_runs(self, h, core):
        core.raises = client.RunPolicyCoreRefused({"code": "not_enough_runs", "runs": 49, "needed": 50})
        r = h.client.post(_url(_system(h), "run-policies", "propose"), json={"metric_key": "tool_mix"},
                          headers=h.headers())
        assert r.status_code == 422 and r.json()["detail"]["code"] == "not_enough_runs"

    @pytest.mark.parametrize("body", [
        {}, {"metric_key": ""}, {"metric_key": "tool_mix", "window_days": 6},
        {"metric_key": "tool_mix", "window_days": 31}, {"metric_key": "tool_mix", "margin": 1.5},
        {"metric_key": "tool_mix", "margin": -0.1}, {"metric_key": "tool_mix", "colour": "red"},
    ])
    def test_the_body_is_bounded(self, h, core, body):
        assert h.client.post(_url(_system(h), "run-policies", "propose"), json=body,
                             headers=h.headers()).status_code == 422
        assert core.calls == []


class TestPermissions:
    def test_a_reader_may_read_a_job_but_not_start_cancel_or_propose(self, h, core):
        """Starting a backtest holds one of the tenant's backtest job slots in
        the core: it is a management action, as cancelling and proposing are.
        A reader (Tenant Read-Only, Tenant Auditor) sees the results."""
        sid = _system(h)
        reader = h.limited_headers("t1", [Permission.RUN_POLICY_READ])
        jobs = _url(sid, "run-policies", "backtest-jobs", "rpbj_x")
        assert h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": FORBID},
                             headers=reader).status_code == 403
        assert h.client.post(_url(sid, "run-policies", "pol-1", "backtest"), json={},
                             headers=reader).status_code == 403
        assert core.calls == []
        assert h.client.get(jobs, headers=reader).status_code == 200
        assert h.client.get(jobs + "/samples", headers=reader).status_code == 200
        assert h.client.delete(jobs, headers=reader).status_code == 403
        assert h.client.post(_url(sid, "run-policies", "propose"), json={"metric_key": "tool_mix"},
                             headers=reader).status_code == 403

    def test_a_manager_may_start_cancel_and_propose(self, h, core):
        sid = _system(h)
        manager = h.limited_headers("t1", [Permission.RUN_POLICY_READ, Permission.RUN_POLICY_MANAGE])
        assert h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": FORBID},
                             headers=manager).status_code == 202
        assert h.client.delete(_url(sid, "run-policies", "backtest-jobs", "rpbj_x"), headers=manager).status_code == 200
        assert h.client.post(_url(sid, "run-policies", "propose"), json={"metric_key": "tool_mix"},
                             headers=manager).status_code == 200

    def test_without_the_permission_nothing_is_sent(self, h, core):
        sid = _system(h)
        nobody = h.limited_headers("t1", [Permission.RESOURCE_GROUP_READ])
        for method, path, body in (
            ("post", _url(sid, "run-policies", "backtest"), {"definition": FORBID}),
            ("post", _url(sid, "run-policies", "pol-1", "backtest"), {}),
            ("get", _url(sid, "run-policies", "backtest-jobs", "rpbj_x"), None),
            ("delete", _url(sid, "run-policies", "backtest-jobs", "rpbj_x"), None),
            ("post", _url(sid, "run-policies", "propose"), {"metric_key": "tool_mix"}),
        ):
            r = getattr(h.client, method)(path, headers=nobody, **({"json": body} if body is not None else {}))
            assert r.status_code == 403, (method, path)
        assert core.calls == []


def _trail(h, sid, action=None):
    """The backtest records of one AI System (the harness is shared)."""
    s = h.Factory()
    try:
        return [r for r in s.query(TenantAdminAuditLog).order_by(TenantAdminAuditLog.timestamp).all()
                if r.action.startswith("run_policy_backtest") and (r.resource_id or "").startswith(f"{sid}/")
                and (action is None or r.action == action)]
    finally:
        s.close()


class TestAudit:
    """A backtest job is state in the core: starting one takes a slot of the
    tenant's, cancelling one ends it. Both are changes an administrator made."""

    def test_starting_a_stored_policys_backtest_is_audited(self, h, core, published):
        sid = _saved(h, published)
        r = h.client.post(_url(sid, "run-policies", RULE["id"], "backtest"), json={"window_days": 7},
                          headers=h.headers())
        assert r.status_code == 202, r.text
        (row,) = _trail(h, sid)
        assert (row.action, row.resource_type, row.resource_id, row.tenant_id, row.success) == (
            "run_policy_backtest_start", "run_policy_backtest_job", f"{sid}/{r.json()['job_id']}", "t1", True)
        assert row.details["before"] is None
        assert row.details["after"] == {
            "job_id": r.json()["job_id"], "ai_system_id": sid, "policy_id": RULE["id"], "window_days": 7,
            "state": "queued", "created_at": JOB["created_at"], "finished_at": None}
        assert row.details["draft"] is False
        assert row.details["definition"] == core.calls[0][1][2]

    def test_starting_a_drafts_backtest_is_audited_with_the_draft(self, h, core):
        sid = _system(h)
        r = h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": FORBID}, headers=h.headers())
        assert r.status_code == 202, r.text
        (row,) = _trail(h, sid, "run_policy_backtest_start")
        assert row.details["draft"] is True and row.details["after"]["policy_id"] == FORBID["id"]
        assert row.details["definition"]["id"] == FORBID["id"]

    def test_cancelling_a_job_is_audited_with_its_state_before_and_after(self, h, core):
        sid = _system(h)
        gone = h.client.delete(_url(sid, "run-policies", "backtest-jobs", "rpbj_x"), headers=h.headers())
        assert gone.status_code == 200, gone.text
        (row,) = _trail(h, sid)
        assert (row.action, row.resource_type, row.resource_id) == (
            "run_policy_backtest_cancel", "run_policy_backtest_job", f"{sid}/rpbj_x")
        assert row.details["before"]["state"] == "running" and row.details["after"]["state"] == "cancelled"
        assert row.details["changes"]["state"] == {"before": "running", "after": "cancelled"}

    def test_a_refused_start_or_cancel_files_nothing(self, h, core):
        sid = _system(h)
        # Refused before the core: an invalid draft.
        assert h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": {**FORBID, "within": "PT25H"}},
                             headers=h.headers()).status_code == 422
        # Refused by the core.
        core.raises = client.RunPolicyCoreUnavailable(client.BACKTEST_UNAVAILABLE, "down")
        assert h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": FORBID},
                             headers=h.headers()).status_code == 503
        assert h.client.delete(_url(sid, "run-policies", "backtest-jobs", "rpbj_x"),
                               headers=h.headers()).status_code == 503
        core.raises = client.BacktestJobNotFound("no such backtest job")
        assert h.client.delete(_url(sid, "run-policies", "backtest-jobs", "rpbj_x"),
                               headers=h.headers()).status_code == 404
        assert _trail(h, sid) == []

    def test_a_start_whose_record_cannot_be_written_is_cancelled_in_the_core(self, h, core, monkeypatch):
        """No job runs in the core that the trail does not show: when the
        record fails, the job just started is cancelled and the start fails."""
        sid = _system(h)

        def broken(*a, **k):
            raise RuntimeError("the audit trail is unavailable")

        monkeypatch.setattr(admin_audit, "record", broken)
        with pytest.raises(RuntimeError):
            h.client.post(_url(sid, "run-policies", "backtest"), json={"definition": FORBID}, headers=h.headers())
        names = [c[0] for c in core.calls]
        assert names == ["start_backtest", "cancel_backtest"]
        assert core.calls[1][1] == ("t1", JOB["job_id"]) and core.calls[1][2] == {"ai_system_id": sid}
