# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run's history follows its audit rows out of the database.

* **Retention.** The sweep that deletes a tenant's `proxy_logs` older than its
  log window deletes, in the same sweep, the `run_event_facts` rows older
  than the window (by `occurred_at`) and the `run_policy_decisions` rows
  older than it (by `decided_at`), and every row of either table that names
  a deleted audit row, in the same transaction as the deletion. Newer rows,
  other tenants' rows and the configuration a run policy is made of
  (`run_policy_named_actions`, `mcp_server_tool_fact_trust`, the policies
  and extractors) are never swept.
* **Erasure.** An erasure that redacts a person's audit rows deletes every
  run event and decision that names one of them (keyed hashes are deleted,
  not redacted); a dry run counts them and changes nothing. Rows of other
  people's steps stay.

Every test runs on SQLite and, with BRUTOR_PG_TESTS=1, on a throwaway
Postgres database where the schema's CHECKs and the real array type hold.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.models.admin.data_erasure import DataErasureRequest
from app.api.v1.models.admin.retention import DataRetentionPolicy
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.run_policy_named_action import RunPolicyNamedAction
from app.database.models.tenant import Tenant
from app.services.data_erasure import erase
from app.services.data_retention.sweeper import (
    prune_log_rows,
    prune_run_history_rows,
    sweep_tenant,
)
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

TENANT = "t1"
OTHER = "t2"
SYSTEM = "sys-loans"


@pytest.fixture(autouse=True)
def every_audit_row_is_written(monkeypatch):
    """These tests are about the run history, not the day close: every audit
    row the gateways accepted is in the database (the watermark is the
    present), as in test_data_retention."""
    monkeypatch.setattr("app.services.cost_rollup.audit_written_through", lambda now: now)


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    if request.param == "sqlite":
        harness = build_admin_harness([], logger_name="test-run-history-retention")
        yield harness
        harness.close()
        return
    if os.environ.get("BRUTOR_PG_TESTS") != "1":
        pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1 (and BRUTOR_PG_TEST_URL for a non-default server)")
    databases = throwaway_pg_database("run_history_retention")
    url = next(databases)
    harness = build_admin_harness([], logger_name="test-run-history-retention",
                                  database_url=url)
    try:
        yield harness
    finally:
        harness.close()
        next(databases, None)


def _now():
    return datetime.now(timezone.utc)


def _log(tenant, *, age_days, subject=None):
    at = _now() - timedelta(days=age_days)
    return ProxyLog(
        id=f"plog-{uuid.uuid4().hex[:12]}", tenant_id=tenant, proxy_type="mcp", end_user_session_id="sess-1",
        http_method="POST", endpoint="/mcp", success=True, timestamp=at, created_at=at,
        request_body_preview="{}", subject_id=subject,
    )


def _event(tenant, log, seq, *, age_days, root="run-1"):
    at = _now() - timedelta(days=age_days)
    return RunEventFact(
        tenant_id=tenant, root_task_id=root, seq=seq, proxy_log_id=log.id, decided_at=at, durability="async",
        ai_system_id=SYSTEM, action="mcp:bureau/verify", decision="allowed", phase="response",
        provenance="gateway_observed", occurred_at=at, facts={"applicant_id": {"h": "a" * 64}},
        facts_hmac_kid="kr-0123456789ab",
        facts_state="extracted",
    )


def _decision(tenant, log, seq, *, age_days, root="run-1", policy="kyc-first"):
    return RunPolicyDecision(
        tenant_id=tenant, root_task_id=root, seq=seq, proxy_log_id=log.id, ai_system_id=SYSTEM,
        policy_id=policy, policy_version=1, kind="requires", verdict="deny", mode="enforce", reason="no_event",
        relied_on_seqs=[1], decided_at=_now() - timedelta(days=age_days),
    )


def _seed_config(s):
    s.add(ResourceGroup(id=SYSTEM, tenant_id=TENANT, name="loans", group_type=GroupType.AI_SYSTEM,
                        hierarchy_level=0, is_active=True))
    s.flush()
    s.add(RunPolicy(tenant_id=TENANT, group_id=SYSTEM, id="kyc-first", kind="requires", definition={},
                    effect="deny", mode="enforce", version=1, enabled=True))
    s.add(RunPolicyNamedAction(tenant_id=TENANT, group_id=SYSTEM, pattern="mcp:bureau/verify",
                               named_at=_now() - timedelta(days=400)))
    s.add(MCPServer(id="srv-1", tenant_id=TENANT, name="bureau", base_url="http://bureau", mcp_endpoint_path="/mcp"))
    s.flush()
    s.add(MCPServerToolFactTrust(tenant_id=TENANT, mcp_server_id="srv-1", tool_name="verify", trusted=True,
                                 created_at=_now() - timedelta(days=400), updated_at=_now() - timedelta(days=400)))


def _count(s, model, **where):
    q = s.query(model)
    for k, v in where.items():
        q = q.filter(getattr(model, k) == v)
    return q.count()


class TestRetention:
    def test_the_log_pass_takes_the_history_of_the_rows_it_deletes(self, h):
        old, new = _log(TENANT, age_days=400), _log(TENANT, age_days=1)
        s = h.Factory()
        s.add_all([old, new])
        s.flush()
        # The event of the old row was completed later than the window: it
        # still names a deleted audit row, so it goes with it.
        s.add_all([_event(TENANT, old, 1, age_days=10), _decision(TENANT, old, 1, age_days=10),
                   _event(TENANT, new, 2, age_days=1), _decision(TENANT, new, 2, age_days=1)])
        s.commit()
        # The prune deletes only rows the daily cost roll-up has read.
        from app.services import cost_rollup

        cutoff = _now() - timedelta(days=365)
        cost_rollup.close_due_days(s, TENANT, until=cost_rollup.day_of(cutoff), written=lambda now: now)
        deleted, _, _ = prune_log_rows(s, TENANT, cutoff)
        s.commit()
        assert deleted == 1
        assert [e.seq for e in s.query(RunEventFact).all()] == [2]
        assert [d.seq for d in s.query(RunPolicyDecision).all()] == [2]
        s.close()

    def test_the_history_pass_deletes_by_its_own_time(self, h):
        s = h.Factory()
        kept_log = _log(TENANT, age_days=1)
        s.add(kept_log)
        s.flush()
        # Rows older than the window whose audit row is already gone (or was
        # never written), beside rows inside it.
        gone = ProxyLog(id="plog-gone")
        s.add_all([_event(TENANT, gone, 1, age_days=400), _decision(TENANT, gone, 1, age_days=400),
                   _event(TENANT, kept_log, 2, age_days=364), _decision(TENANT, kept_log, 2, age_days=364)])
        s.commit()
        events, decisions = prune_run_history_rows(s, TENANT, _now() - timedelta(days=365))
        s.commit()
        assert (events, decisions) == (1, 1)
        assert [e.seq for e in s.query(RunEventFact).all()] == [2]
        assert [d.seq for d in s.query(RunPolicyDecision).all()] == [2]
        s.close()

    def test_another_tenants_history_is_untouched(self, h):
        s = h.Factory()
        mine, theirs = _log(TENANT, age_days=400), _log(OTHER, age_days=400)
        s.add_all([mine, theirs])
        s.flush()
        s.add_all([_event(TENANT, mine, 1, age_days=400), _event(OTHER, theirs, 1, age_days=400),
                   _decision(TENANT, mine, 1, age_days=400), _decision(OTHER, theirs, 1, age_days=400)])
        s.commit()
        prune_log_rows(s, TENANT, _now() - timedelta(days=365))
        prune_run_history_rows(s, TENANT, _now() - timedelta(days=365))
        s.commit()
        assert _count(s, RunEventFact, tenant_id=OTHER) == 1 and _count(s, RunPolicyDecision, tenant_id=OTHER) == 1
        assert _count(s, RunEventFact, tenant_id=TENANT) == 0 and _count(s, RunPolicyDecision, tenant_id=TENANT) == 0
        s.close()

    def test_the_sweep_reports_the_history_and_keeps_the_configuration(self, h):
        s = h.Factory()
        _seed_config(s)
        old = _log(TENANT, age_days=400)
        s.add(old)
        s.flush()
        s.add_all([_event(TENANT, old, 1, age_days=400), _decision(TENANT, old, 1, age_days=400)])
        tenant = s.query(Tenant).filter(Tenant.id == TENANT).one()
        tenant.data_retention = {"store_bodies": "full", "log_days": 365}
        s.commit()
        result = sweep_tenant(s, tenant, DataRetentionPolicy(log_days=365))
        assert result.errors == [] and result.unconverged == []
        assert result.logs_deleted == 1
        assert (result.run_events_deleted, result.run_decisions_deleted) == (1, 1)
        assert _count(s, RunEventFact) == 0 and _count(s, RunPolicyDecision) == 0
        assert _count(s, RunPolicyNamedAction) == 1
        assert _count(s, MCPServerToolFactTrust) == 1
        assert _count(s, RunPolicy) == 1
        s.close()

    def test_without_a_log_window_nothing_of_the_history_goes(self, h):
        s = h.Factory()
        old = _log(TENANT, age_days=4000)
        s.add(old)
        s.flush()
        s.add_all([_event(TENANT, old, 1, age_days=4000), _decision(TENANT, old, 1, age_days=4000)])
        tenant = s.query(Tenant).filter(Tenant.id == TENANT).one()
        s.commit()
        result = sweep_tenant(s, tenant, DataRetentionPolicy())
        assert (result.run_events_deleted, result.run_decisions_deleted) == (0, 0)
        assert _count(s, RunEventFact) == 1 and _count(s, RunPolicyDecision) == 1
        s.close()

    def test_the_history_pass_drains_in_batches(self, h):
        s = h.Factory()
        gone = ProxyLog(id="plog-gone")
        s.add_all([_event(TENANT, gone, i, age_days=400) for i in range(1, 8)])
        s.add_all([_decision(TENANT, gone, i, age_days=400) for i in range(1, 8)])
        tenant = s.query(Tenant).filter(Tenant.id == TENANT).one()
        s.commit()
        result = sweep_tenant(s, tenant, DataRetentionPolicy(log_days=365), batch=2)
        assert (result.run_events_deleted, result.run_decisions_deleted) == (7, 7)
        assert "run_history" not in result.unconverged
        s.close()


class TestErasure:
    def _seed(self, s):
        mine, theirs = _log(TENANT, age_days=1, subject="person-1"), _log(TENANT, age_days=1, subject="person-2")
        s.add_all([mine, theirs])
        s.flush()
        s.add_all([
            _event(TENANT, mine, 1, age_days=1), _decision(TENANT, mine, 1, age_days=1),
            _decision(TENANT, mine, 1, age_days=1, policy="no-export"),
            _event(TENANT, theirs, 2, age_days=1), _decision(TENANT, theirs, 2, age_days=1),
        ])
        s.commit()
        return mine, theirs

    def test_an_erasure_deletes_the_history_of_the_persons_steps(self, h):
        s = h.Factory()
        mine, theirs = self._seed(s)
        event = erase(s, TENANT, DataErasureRequest(subject_id="person-1"), requested_by="admin")
        s.commit()
        assert event.counts["run_event_facts"] == 1
        assert event.counts["run_policy_decisions"] == 2
        assert [e.proxy_log_id for e in s.query(RunEventFact).all()] == [theirs.id]
        assert [d.proxy_log_id for d in s.query(RunPolicyDecision).all()] == [theirs.id]
        s.close()

    def test_a_dry_run_counts_and_changes_nothing(self, h):
        s = h.Factory()
        self._seed(s)
        event = erase(s, TENANT, DataErasureRequest(subject_id="person-1", dry_run=True), requested_by="admin")
        s.commit()
        assert (event.counts["run_event_facts"], event.counts["run_policy_decisions"]) == (1, 2)
        assert _count(s, RunEventFact) == 2 and _count(s, RunPolicyDecision) == 3
        s.close()

    def test_a_second_erasure_finds_nothing_more(self, h):
        s = h.Factory()
        self._seed(s)
        erase(s, TENANT, DataErasureRequest(subject_id="person-1"), requested_by="admin")
        s.commit()
        again = erase(s, TENANT, DataErasureRequest(subject_id="person-1"), requested_by="admin")
        s.commit()
        assert (again.counts["run_event_facts"], again.counts["run_policy_decisions"]) == (0, 0)
        s.close()

    def test_an_erasure_without_audit_rows_counts_zero(self, h):
        s = h.Factory()
        self._seed(s)
        event = erase(s, TENANT, DataErasureRequest(subject_id="nobody"), requested_by="admin")
        s.commit()
        assert (event.counts["run_event_facts"], event.counts["run_policy_decisions"]) == (0, 0)
        assert _count(s, RunEventFact) == 2
        s.close()
