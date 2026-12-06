# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A replay case is a copy of production data, and never outlives its source.

A suite freezes recorded production runs: each case holds the root request
as it was sent and the run's recorded facts, and every stored replay result
describes the run's steps. The properties held here:

* **Erasure reaches the copies.** A data subject erasure deletes every case
  whose source request was the subject's, or whose run has a step of theirs,
  and strips that case's step detail from every stored result: afterwards
  no suite case and no stored result holds their content or identifiers.
  It works after the source rows are gone (the case carries the subject's
  pseudonymous keys, the email only hashed).
* **Retention reaches the copies.** The body window removes the copied body;
  the run and log windows (and a manual log cleanup) delete the cases of the
  runs and steps they delete.
* **Tenant deletion reaches every replay table.**
* **The gate does not pass on a suite missing cases silently.** A suite that
  lost a case is stale and refused until rebuilt or accepted (audited), and
  then only a run that started after the acceptance counts.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.api.v1.endpoints.admin.data_erasure import create_data_erasure_router
from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.ai_system_liveness import AISystemLivenessExpectation
from app.database.models.ai_system_replay import (
    REPLAY_COMPLETED,
    AISystemChangePreview,
    AISystemReplayCase,
    AISystemReplayRun,
    AISystemReplaySuite,
)
from app.database.models.ai_system_run import AISystemRun
from app.database.models.end_user import EndUser
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.tenant import Tenant
from app.services import ai_system_contract_service as contracts
from tests.contract_actors import person
from app.services import ai_system_lifecycle_gate as gate
from app.services.ai_system_suite_builder import build_suite
from app.services.data_retention.sweeper import sweep_tenant
from app.services.replay_data import email_sha256
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

T = "t1"
SYS = "sys"
ALICE_EMAIL = "Alice@Example.com"
ALICE_TEXT = "my address is 1 Main St"


@pytest.fixture(scope="module")
def database_url():
    yield from throwaway_pg_database("replay_privacy")


def _log(lid, root, *, user=None, email=None, body="hello", age_days=1, subject=None, idp=None):
    when = datetime.now(timezone.utc) - timedelta(days=age_days)
    return ProxyLog(
        id=lid, tenant_id=T, proxy_type="llm", end_user_session_id="sess", http_method="POST",
        endpoint="/v1/chat", success=True, timestamp=when, created_at=when, root_task_id=root,
        gateway_user_id=user, idp_user_email=email, idp_user_id=idp, subject_id=subject,
        request_body_preview=body, guardrail_blocked=False, argument_policy_denied=False,
    )


def _run(rid, root, age_days=1):
    return AISystemRun(
        id=rid, tenant_id=T, root_task_id=root, ai_system_id=SYS,
        started_at=datetime.now(timezone.utc) - timedelta(days=age_days),
        terminal_state="completed", finalized_by="explicit", chain_integrity="intact",
        reopened_count=0, action_count=2,
    )


@pytest.fixture(scope="module")
def harness(database_url):
    log = BrutorLogger("t")
    built = build_admin_harness(
        [create_data_erasure_router(log), create_ai_system_response_router(log)], database_url=database_url,
        extra_tenants=("t3",),
    )
    yield built
    built.close()


@pytest.fixture()
def h(harness):
    from app.database.models.ai_system_contract import AISystemContract
    from app.database.models.audit_chain_prune import AuditChainPrune
    from app.database.models.data_erasure import DataErasureEvent

    def reset(s):
        for model in (TenantAdminAuditLog, AISystemReplayRun, AISystemChangePreview, AISystemReplayCase,
                      AISystemContract, AISystemLivenessExpectation, ProxyLog, AISystemRun,
                      AuditChainPrune, DataErasureEvent):
            s.query(model).delete(synchronize_session=False)
        s.query(ResourceGroup).filter(ResourceGroup.id == SYS).update(
            {"replay_suite_id": None}, synchronize_session=False)
        s.query(AISystemReplaySuite).delete(synchronize_session=False)
        s.query(ResourceGroup).filter(ResourceGroup.id == SYS).delete(synchronize_session=False)
        s.query(EndUser).filter(EndUser.username == "alice").delete(synchronize_session=False)

    harness.seed(reset)

    def seed(s):
        s.add(ResourceGroup(
            id=SYS, tenant_id=T, name=SYS, description=SYS, hierarchy_level=0, inherit_resources=False,
            is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
            owner="team", intended_use="x", lifecycle_stage="approved", autonomy_level="autonomous",
        ))
        u = EndUser(tenant_id=T, username="alice", email=ALICE_EMAIL, is_active=True, password_hash="x")
        s.add(u)
        s.flush()
        harness.alice = u.id
        # Three recorded runs: alice's own; bob's, in which alice took a
        # delegated step; carol's, untouched by alice.
        s.add(_run("run-a", "root-a"))
        s.add(_log("pl-a", "root-a", user=str(u.id), email="alice@example.com", body=ALICE_TEXT))
        s.add(_run("run-b", "root-b"))
        s.add(_log("pl-b1", "root-b", user="bob", body="bob's request"))
        s.add(_log("pl-b2", "root-b", user="bob", subject=str(u.id), body="for alice"))
        s.add(_run("run-c", "root-c"))
        s.add(_log("pl-c", "root-c", user="carol", body="carol's request"))
        s.add(AISystemLivenessExpectation(id="lv", tenant_id=T, ai_system_id=SYS, mode="on_demand", enabled=True))

    harness.seed(seed)
    s = harness.Factory()
    try:
        suite, report = build_suite(s, tenant_id=T, ai_system_id=SYS, name="prod", target_case_count=10)
        assert report["cases_created"] == 3, report
        system = s.get(ResourceGroup, SYS)
        system.replay_suite_id = suite.id
        contract, _ = contracts.mint(s, system)
        contracts.approve(s, contract, approver=person("approver"))
        cases = {c.source_run_id: c.id for c in s.query(AISystemReplayCase)}
        # A completed run of the suite with each case's step detail.
        s.add(AISystemReplayRun(
            id="rr-1", tenant_id=T, suite_id=suite.id, ai_system_id=SYS, contract_id=contract.id,
            status=REPLAY_COMPLETED, pass_rate=1.0, total_cases=3, matched=3,
            started_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            finished_at=datetime.now(timezone.utc),
            case_results=[
                {"case_id": cid, "verdict": "matched", "is_critical": False,
                 "reasons": [f"step of {run}"],
                 "changed_actions": [{"index": 0, "target": "crm_lookup", "was_allowed": True,
                                      "verdict": "Allowed"}]}
                for run, cid in sorted(cases.items())
            ],
        ))
        s.commit()
        harness.suite_id = suite.id
        harness.cases = cases
    finally:
        s.close()
    yield harness


def _gate(h):
    s = h.Factory()
    try:
        system = s.get(ResourceGroup, SYS)
        decision = gate.evaluate(s, system, "active")
        return next(r for r in decision.requirements if r.key == gate.REQ_REPLAY_PASSED)
    finally:
        s.close()


def _replay_text(h) -> str:
    """Every byte the replay tables hold, as text."""
    s = h.Factory()
    try:
        rows = [c.to_dict() for c in s.query(AISystemReplayCase)]
        rows += [r.to_dict() for r in s.query(AISystemReplayRun)]
        rows += [x.to_dict() for x in s.query(AISystemReplaySuite)]
        return json.dumps(rows, default=str)
    finally:
        s.close()


class TestFreezing:
    def test_a_case_stores_its_source_time_and_who_made_it_pseudonymously(self, h):
        s = h.Factory()
        try:
            case = s.get(AISystemReplayCase, h.cases["run-a"])
            assert case.recorded_request["body"] == ALICE_TEXT
            assert case.subject_gateway_user_id == str(h.alice)
            assert case.subject_email_sha256 == email_sha256(ALICE_EMAIL)
            assert case.recorded_at is not None
        finally:
            s.close()
        # The email itself is never stored on a case.
        assert "alice@example.com" not in _replay_text(h).lower()

    def test_the_gate_passes_on_the_intact_suite(self, h):
        assert _gate(h).satisfied, _gate(h).detail


class TestErasure:
    def _erase(self, h, **body):
        r = h.client.post("/v1/admin/data-erasure", json=body, headers=h.headers(T))
        assert r.status_code == 200, r.text
        return r.json()["counts"]

    def test_no_case_or_result_holds_the_subjects_content_afterwards(self, h):
        assert ALICE_TEXT in _replay_text(h)
        counts = self._erase(h, email="alice@example.com")
        # Her own run, and bob's run that holds a step of hers.
        assert counts["replay_cases"] == 2
        assert counts["replay_run_results"] == 1
        text = _replay_text(h)
        assert ALICE_TEXT not in text and "for alice" not in text
        s = h.Factory()
        try:
            # No case left names her, by any key.
            for case in s.query(AISystemReplayCase):
                assert str(h.alice) not in (case.subject_gateway_user_id, case.subject_id)
                assert case.subject_email_sha256 != email_sha256(ALICE_EMAIL)
            left = {c.source_run_id for c in s.query(AISystemReplayCase)}
            assert left == {"run-c"}
            results = {e["case_id"]: e for e in s.get(AISystemReplayRun, "rr-1").case_results}
            for run in ("run-a", "run-b"):
                entry = results[h.cases[run]]
                # The verdict stays, so the run's counts still add up; the
                # step detail derived from the erased run goes.
                assert entry == {"case_id": h.cases[run], "verdict": "matched", "is_critical": False,
                                 "removed": "erasure"}
            assert results[h.cases["run-c"]]["changed_actions"], "carol's case keeps its detail"
            suite = s.get(AISystemReplaySuite, h.suite_id)
            assert suite.cases_removed == 2 and suite.stale_since is not None
        finally:
            s.close()

    def test_erasure_reaches_the_copy_after_the_source_rows_are_gone(self, h):
        s = h.Factory()
        try:
            s.query(ProxyLog).delete()
            s.commit()
        finally:
            s.close()
        counts = self._erase(h, end_user_id=h.alice)
        # Her own case, found by the keys the case stored; bob's run is no
        # longer reachable through her step (the step is gone) and its root
        # request was bob's.
        assert counts["replay_cases"] == 1
        assert ALICE_TEXT not in _replay_text(h)

    def test_a_dry_run_counts_and_changes_nothing(self, h):
        counts = self._erase(h, email="alice@example.com", dry_run=True)
        assert (counts["replay_cases"], counts["replay_run_results"]) == (2, 1)
        assert ALICE_TEXT in _replay_text(h)
        s = h.Factory()
        try:
            assert s.get(AISystemReplaySuite, h.suite_id).stale_since is None
        finally:
            s.close()


class TestTheGateAfterRemoval:
    def test_a_suite_missing_cases_is_refused_until_accepted_and_then_needs_a_new_run(self, h):
        assert _gate(h).satisfied
        TestErasure._erase(None, h, email="alice@example.com")
        req = _gate(h)
        assert not req.satisfied
        assert "stale" in req.detail and "2 case(s) removed" in req.detail
        status = h.client.get(f"/v1/admin/ai-systems/{SYS}/replay", headers=h.headers(T)).json()
        assert status["gate_state"] == "stale" and status["cases_removed"] == 2

        r = h.client.post(
            f"/v1/admin/ai-systems/{SYS}/replay/suites/{h.suite_id}/accept-removed-cases", headers=h.headers(T))
        assert r.status_code == 200, r.text
        assert r.json()["gate_state"] == "never_run"
        # The run from before the acceptance is evidence about the bigger suite.
        assert not _gate(h).satisfied
        s = h.Factory()
        try:
            assert s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action == "ai_system_replay_suite_accept_removed_cases").count() == 1
            contract = contracts.latest_contract(s, T, SYS)
            s.add(AISystemReplayRun(
                id="rr-2", tenant_id=T, suite_id=h.suite_id, ai_system_id=SYS, contract_id=contract.id,
                status=REPLAY_COMPLETED, pass_rate=1.0, total_cases=1, matched=1,
                started_at=datetime.now(timezone.utc) + timedelta(seconds=1),
                finished_at=datetime.now(timezone.utc) + timedelta(seconds=2), case_results=[],
            ))
            s.commit()
        finally:
            s.close()
        assert _gate(h).satisfied
        again = h.client.post(
            f"/v1/admin/ai-systems/{SYS}/replay/suites/{h.suite_id}/accept-removed-cases", headers=h.headers(T))
        assert again.status_code == 409


class TestRetention:
    @pytest.fixture(autouse=True)
    def _audit_rows_all_written(self, monkeypatch):
        """Every audit row the gateways accepted is in the database: the cost
        roll-up may close each day, so the audit prune is not held back
        (`tests/test_cost_rollup_watermark_redis.py` holds the watermark
        itself). Without it the log window would delete nothing."""
        monkeypatch.setattr("app.services.cost_rollup.audit_written_through", lambda now: now)

    def _sweep(self, h, **windows):
        s = h.Factory()
        try:
            tenant = s.get(Tenant, T)
            return sweep_tenant(s, tenant, DataRetentionPolicy(**windows),
                                now=datetime.now(timezone.utc) + timedelta(days=10))
        finally:
            s.close()

    def test_the_body_window_removes_the_copied_body_and_keeps_the_case(self, h):
        result = self._sweep(h, body_days=5)
        assert result.replay_case_bodies_scrubbed == 3, result
        assert ALICE_TEXT not in _replay_text(h)
        s = h.Factory()
        try:
            for case in s.query(AISystemReplayCase):
                assert "body" not in case.recorded_request and case.request_body_pruned_at is not None
                assert case.recorded_request["endpoint"] == "/v1/chat"
            assert s.get(AISystemReplaySuite, h.suite_id).stale_since is None
        finally:
            s.close()
        assert self._sweep(h, body_days=5).replay_case_bodies_scrubbed == 0

    def test_the_log_window_deletes_the_cases_of_the_deleted_steps(self, h):
        result = self._sweep(h, log_days=5)
        assert result.logs_deleted == 4 and result.replay_cases_removed == 3, result
        s = h.Factory()
        try:
            assert s.query(AISystemReplayCase).count() == 0
            assert s.get(AISystemReplaySuite, h.suite_id).stale_since is not None
            entries = s.get(AISystemReplayRun, "rr-1").case_results
            assert all(e.get("removed") == "retention" and "changed_actions" not in e for e in entries)
        finally:
            s.close()
        assert ALICE_TEXT not in _replay_text(h)
        assert not _gate(h).satisfied

    def test_the_run_window_deletes_the_cases_of_the_deleted_runs(self, h):
        result = self._sweep(h, run_days=5)
        assert result.runs_deleted == 3 and result.replay_cases_removed == 3, result
        s = h.Factory()
        try:
            assert s.query(AISystemReplayCase).count() == 0
        finally:
            s.close()
        assert not _gate(h).satisfied

    def test_a_manual_log_cleanup_deletes_the_cases_too(self, h):
        import asyncio

        from app.services.proxy_log_service import UnifiedProxyLogService

        s = h.Factory()
        try:
            service = UnifiedProxyLogService(BrutorLogger("t"))
            for log in s.query(ProxyLog).filter(ProxyLog.root_task_id == "root-c"):
                log.timestamp = datetime.now(timezone.utc) - timedelta(days=200)
            s.commit()
            asyncio.run(service.cleanup_old_logs(s, T, days_to_keep=90))
            s.commit()
            assert {c.source_run_id for c in s.query(AISystemReplayCase)} == {"run-a", "run-b"}
            assert s.get(AISystemReplaySuite, h.suite_id).cases_removed == 1
        finally:
            s.close()


def test_tenant_deletion_leaves_no_replay_row(h):
    """Every replay table carries `tenant_id`, so the generic purge (both the
    tenant deletion and the edition reset use it) deletes it all."""
    from app.services.tenant.tenant_purge import purge_tenant_data

    gone = "t3"
    s = h.Factory()
    try:
        s.add(ResourceGroup(
            id="sys-t3", tenant_id=gone, name="sys-t3", description="x", hierarchy_level=0,
            inherit_resources=False, is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM,
            system_kind="agent",
        ))
        s.flush()
        s.add(AISystemReplaySuite(id="suite-t3", tenant_id=gone, ai_system_id="sys-t3", name="p"))
        s.flush()
        s.add(AISystemReplayCase(id="case-t3", tenant_id=gone, suite_id="suite-t3", recorded_request={"body": "x"},
                                 recorded_trajectory={}))
        s.add(AISystemChangePreview(
            id="cpv-t3", tenant_id=gone, ai_system_id="sys-t3", changes=[], base_closure={}, base_hash="a",
            draft_closure={}, draft_hash="b", created_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        ))
        s.flush()
        s.add(AISystemReplayRun(id="rr-t3", tenant_id=gone, suite_id="suite-t3", ai_system_id="sys-t3",
                                preview_id="cpv-t3", preview_side="draft", case_results=[{"case_id": "case-t3"}]))
        s.commit()
        purge_tenant_data(s, gone)
        s.commit()
        for model in (AISystemReplaySuite, AISystemReplayCase, AISystemReplayRun, AISystemChangePreview):
            assert s.query(model).filter(model.tenant_id == gone).count() == 0, model.__tablename__
            assert s.query(model).filter(model.tenant_id == T).count() > 0 or model is AISystemChangePreview
    finally:
        s.close()
