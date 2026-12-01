# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# A delegate's outcome basis in the run API

  * `GET /v1/admin/runs/{id}`: the outbound A2A action carries what the
    delegate reported: the outcome id, the basis in sealed form (record ids as
    keyed hashes), its call-time conformance, and the clear record ids and raw
    text for a caller who may read stored bodies. Withheld otherwise, and
    "erased" once an erasure removed them. Every other action carries none of
    it. The run says how many of its segments deviated;
  * `GET /v1/admin/ai-systems/{id}/served-calls`: the segment's re-judged
    basis, in sealed form only (a segment never holds a clear id);
  * System Logs: `ProxyLog.to_dict` withholds the clear basis without the
    bodies permission.

On SQLite by default; BRUTOR_PG_TESTS=1 runs it on Postgres too.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import functools
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_runs import create_ai_system_runs_router
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.database.models.ai_system_run import AISystemRun
from app.database.models.ai_system_run_segment import AISystemRunSegment
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from tests.admin_endpoint_harness import build_admin_harness
from tests.core_repo import core_repo_path
from tests.test_ai_system_runs_routes_smoke import database_url  # noqa: F401

TENANT = "t1"
SYS, SVC = "sys-screening", "sys-fraud"
# A placeholder; the clock is read when the module's tests run, not when it is
# collected (`_half_an_hour_ago`).
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(scope="module", autouse=True)
def _half_an_hour_ago():
    import sys

    module = sys.modules[__name__]
    saved = module.T0
    module.T0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=30)
    yield
    module.T0 = saved


@functools.lru_cache(maxsize=None)
def _expect(name):
    """A case's expected stored objects from the published fixture (read
    when a test runs, never at import)."""
    path = core_repo_path() / "tests" / "fixtures" / "outcome_basis_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the outcome basis fixture is required")
    doc = json.loads(path.read_text(encoding="utf-8"))
    return next(c for c in doc["cases"] if c["name"] == name)["expect"]


def _ok():
    return _expect("ok_header")


def _missing():
    return _expect("required_but_nothing_sent")


def _clear_id():
    return _ok()["outcome_basis_clear"]["records"][0]["id"]


def _group(gid):
    return ResourceGroup(id=gid, tenant_id=TENANT, name=gid, description="d", hierarchy_level=0,
                         inherit_resources=True, is_active=True, is_system=False,
                         group_type=GroupType.AI_SYSTEM)


def _run(rid, root, deviations=0):
    return AISystemRun(id=rid, tenant_id=TENANT, root_task_id=root, ai_system_id=SYS, started_at=T0,
                       ended_at=T0 + timedelta(seconds=10), terminal_state="completed",
                       finalized_by="explicit", action_count=2, delegate_basis_deviation_count=deviations)


def _log(rid, root, i, **kw):
    base = dict(id=rid, tenant_id=TENANT, timestamp=T0 + timedelta(seconds=i), root_task_id=root,
                end_user_session_id="s", http_method="POST", endpoint="/", success=True,
                http_status_code=200, resource_group_id=SYS, current_task_id=f"task-{rid}")
    base.update(kw)
    return ProxyLog(**base)


def _outbound(rid, root, i, expect, **kw):
    # A JSONB column given None stores the JSON value null: a clear basis
    # that is not there is not passed at all (SQL NULL, as the writer does).
    if expect["outcome_basis_clear"] is not None:
        kw["outcome_basis_clear"] = expect["outcome_basis_clear"]
    return _log(rid, root, i, proxy_type="a2a", proxy_subtype="outbound", server_id="card-fraud",
                mcp_capability_name="screening.fraud", outcome_id="screening_completed.clear",
                outcome_basis=expect["outcome_basis"],
                outcome_basis_conformance=expect["basis_conformance"], **kw)


@pytest.fixture(scope="module")
def harness(database_url):  # noqa: F811
    h = build_admin_harness([create_ai_system_runs_router(BrutorLogger("run-basis"))],
                            logger_name="run-basis", database_url=database_url)

    def seed(s):
        s.add_all([_group(SYS), _group(SVC)])
        s.flush()
        s.add_all([_run("run-ok", "root-ok"), _run("run-erased", "root-erased"),
                   _run("run-missing", "root-missing", deviations=1), _run("run-bad", "root-bad")])
        s.flush()
        s.add_all([
            # A client's own run-closing report: an outcome id, no basis.
            _log("pl-close", "root-ok", 1, proxy_type="llm", proxy_subtype="chat_completions",
                 outcome_id="application_processed.loan_approved"),
            _outbound("pl-ok", "root-ok", 2, _ok()),
            _outbound("pl-erased", "root-erased", 2, dict(_ok(), outcome_basis_clear=None),
                      erased_at=T0 + timedelta(minutes=5)),
            _outbound("pl-missing", "root-missing", 2, _missing()),
        ])
        # A basis the database CHECK would refuse on Postgres: the reader
        # must refuse it on any engine (only stored through SQLite here).
        if s.bind.dialect.name != "postgresql":
            s.add(_outbound("pl-bad", "root-bad", 2, dict(
                _ok(), outcome_basis=dict(_ok()["outcome_basis"], note="x"))))
        s.add(AISystemRunSegment(
            id="seg-ok", run_id="run-ok", tenant_id=TENANT, root_task_id="root-ok", root_system_id=SYS,
            caller_system_id=SYS, segment_system_id=SVC, min_depth=1, first_action_at=T0,
            last_action_at=T0 + timedelta(seconds=3), action_count=2, outcome="answered",
            outcome_id="screening_completed.clear", outcome_conformance="declared",
            outcome_basis=_ok()["outcome_basis"], outcome_basis_conformance="ok",
        ))

    h.seed(seed)
    yield h
    h.close()


def _actions(harness, run, headers=None):
    r = harness.client.get(f"/v1/admin/runs/{run}", headers=headers or harness.headers(TENANT))
    assert r.status_code == 200, r.text
    return {a["id"]: a for a in r.json()["actions"]}, r.json()


def test_the_outbound_action_carries_the_delegate_report(harness):
    actions, _ = _actions(harness, "run-ok")
    a = actions["pl-ok"]
    assert a["outcome_id"] == "screening_completed.clear"
    assert a["outcome_basis"] == _ok()["outcome_basis"]
    assert a["outcome_basis_conformance"] == "ok"
    assert a["outcome_basis_clear"] == _ok()["outcome_basis_clear"]
    assert (a["outcome_basis_erased"], a["outcome_basis_clear_withheld"], a["outcome_basis_unreadable"]) == (
        False, False, False)


def test_other_actions_carry_no_report(harness):
    actions, _ = _actions(harness, "run-ok")
    a = actions["pl-close"]
    # A client's run-closing report is the run's outcome, not a delegate's.
    assert a["outcome_id"] is None and a["outcome_basis"] is None
    assert a["outcome_basis_conformance"] is None and a["outcome_basis_clear"] is None


def test_the_clear_basis_needs_the_bodies_permission(harness):
    limited = harness.limited_headers(TENANT, [Permission.RESOURCE_GROUP_READ])
    actions, _ = _actions(harness, "run-ok", limited)
    a = actions["pl-ok"]
    assert a["outcome_basis"] == _ok()["outcome_basis"]
    assert a["outcome_basis_clear"] is None
    assert a["outcome_basis_clear_withheld"] is True
    assert _clear_id() not in json.dumps(a)
    reader = harness.limited_headers(TENANT, [Permission.RESOURCE_GROUP_READ, Permission.PROXY_LOGS_READ_BODIES])
    actions, _ = _actions(harness, "run-ok", reader)
    assert actions["pl-ok"]["outcome_basis_clear"] == _ok()["outcome_basis_clear"]


def test_an_erased_basis_says_so_and_keeps_the_sealed_hash(harness):
    actions, _ = _actions(harness, "run-erased")
    a = actions["pl-erased"]
    assert a["outcome_basis_erased"] is True
    assert a["outcome_basis_clear"] is None
    assert a["outcome_basis"]["records"] == _ok()["outcome_basis"]["records"]


def test_nothing_sent_is_not_erased(harness):
    actions, run = _actions(harness, "run-missing")
    a = actions["pl-missing"]
    assert a["outcome_basis"] == _missing()["outcome_basis"]
    assert a["outcome_basis_conformance"] == "missing"
    assert a["outcome_basis_erased"] is False and a["outcome_basis_clear"] is None
    assert run["delegate_basis_deviation_count"] == 1


def test_an_unreadable_stored_basis_is_flagged_and_not_passed_through(harness):
    if harness.engine.dialect.name == "postgresql":
        # There the sealed-form CHECK refuses the row before any reader.
        from sqlalchemy.exc import IntegrityError

        s = harness.Factory()
        try:
            s.add(_outbound("pl-bad", "root-bad", 2, dict(
                _ok(), outcome_basis=dict(_ok()["outcome_basis"], note="x"))))
            with pytest.raises(IntegrityError, match="ck_proxy_logs_outcome_basis_sealed_form"):
                s.flush()
        finally:
            s.rollback()
            s.close()
        return
    actions, _ = _actions(harness, "run-bad")
    a = actions["pl-bad"]
    assert a["outcome_basis_unreadable"] is True
    assert a["outcome_basis"] is None and a["outcome_basis_clear"] is None


def test_the_run_list_carries_the_deviation_count(harness):
    r = harness.client.get(f"/v1/admin/ai-systems/{SYS}/runs", headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    runs = {x["id"]: x for x in r.json()["runs"]}
    assert runs["run-missing"]["delegate_basis_deviation_count"] == 1
    assert runs["run-ok"]["delegate_basis_deviation_count"] == 0


def test_a_served_call_carries_the_sealed_basis_only(harness):
    r = harness.client.get(f"/v1/admin/ai-systems/{SVC}/served-calls?period_hours=0",
                           headers=harness.headers(TENANT))
    assert r.status_code == 200, r.text
    (call,) = r.json()["calls"]
    assert call["outcome_basis"] == _ok()["outcome_basis"]
    assert call["outcome_basis_conformance"] == "ok"
    assert _clear_id() not in json.dumps(call)
    assert "outcome_basis_clear" not in call


def test_system_logs_withhold_the_clear_basis_without_the_bodies_permission():
    row = ProxyLog(id="x", tenant_id=TENANT, proxy_type="a2a", proxy_subtype="outbound",
                   outcome_id="screening_completed.clear", outcome_basis=_ok()["outcome_basis"],
                   outcome_basis_clear=_ok()["outcome_basis_clear"], outcome_basis_conformance="ok")
    assert row.to_dict()["outcome_basis_clear"] is None
    assert row.to_dict()["outcome_basis_clear_state"] == "withheld"
    assert row.to_dict(include_sensitive=True)["outcome_basis_clear"] == _ok()["outcome_basis_clear"]
    assert row.to_dict(include_sensitive=True)["outcome_basis_clear_state"] == "available"
    row.outcome_basis_clear = None
    assert row.to_dict(include_sensitive=True)["outcome_basis_clear_state"] == "erased"
    row.outcome_basis, row.outcome_basis_clear = _missing()["outcome_basis"], None
    assert row.to_dict(include_sensitive=True)["outcome_basis_clear_state"] == "none"
