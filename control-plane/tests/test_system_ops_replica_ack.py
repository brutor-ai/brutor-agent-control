# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Acknowledged System Operations actions: reset, release, Redis recycle.

The reset and the release returned `202 queued` and wrote their audit row
before anything happened, and the gateway logged "mutation pending"; the
Redis recycle answered `noop`. Now each is an acknowledged action
(`app/services/system_ops/replica_ack.py`):

  * the live gateway replicas are counted (the application names of their
    listener connections), the action is sent, and every replica's answer is
    collected until all answered or the deadline passed;
  * the answer says how many replicas there were, how many answered and how
    many applied it, and names those that did not;
  * the audit row is written only after that, with the same count — never
    before, and not at all when nothing could be sent (503).

The HTTP tests replace the collector; the collector itself runs against a
real Postgres (`BRUTOR_PG_TESTS=1`) with replicas played by threads that
LISTEN and answer as the gateway does, and one that is live and silent.
"""

from __future__ import annotations

import json
import os
import threading
import uuid

import psycopg2
import psycopg2.extensions
import pytest

from app.core.logging_system import BrutorLogger
from app.database.models.system_operation_log import SystemOperationLog
from app.services.system_ops import replica_ack
from app.services.system_ops.notify import (
    CHANNEL_COUNTERS_RESET,
    CHANNEL_REDIS_RECYCLE,
    CHANNEL_SYSTEM_ACK,
    SystemAckPayload,
)
from tests.admin_endpoint_harness import build_admin_harness
from tests.principal_matrix import community_principals


def ack(instance: str, applied: bool = True, cid: str = "c0ffee00", **extra) -> SystemAckPayload:
    return SystemAckPayload.model_validate(
        {
            "correlation_id": cid,
            "action": "counters_reset",
            "instance_id": instance,
            "applied": applied,
            **extra,
        }
    )


# ---------------------------------------------------------------------------
# The count
# ---------------------------------------------------------------------------


class TestSummary:
    def test_every_live_replica_applied(self):
        r = replica_ack.AckResult("c0ffee00", ["a", "b"], {"a": ack("a"), "b": ack("b")})
        s = r.summary()
        assert (s["outcome"], s["replicas"], s["acknowledged"], s["applied"]) == ("applied", 2, 2, 2)
        assert s["missing"] == [] and s["failed"] == []

    def test_a_silent_replica_makes_it_partial_and_is_named(self):
        r = replica_ack.AckResult("c0ffee00", ["a", "b", "lost"], {"a": ack("a"), "b": ack("b")})
        s = r.summary()
        assert (s["outcome"], s["replicas"], s["acknowledged"], s["applied"]) == ("partial", 3, 2, 2)
        assert s["missing"] == ["lost"]
        lost = next(x for x in s["replica_answers"] if x["instance_id"] == "lost")
        assert lost == {
            "instance_id": "lost", "answered": False, "applied": False,
            "shared": None, "local_removed": None, "recycle": None, "error": None,
        }

    def test_an_answer_that_did_not_apply_is_failed(self):
        r = replica_ack.AckResult(
            "c0ffee00", ["a", "b"],
            {"a": ack("a"), "b": ack("b", applied=False, error="redis unreachable")},
        )
        s = r.summary()
        assert s["outcome"] == "partial" and s["failed"] == ["b"]

    def test_no_live_replica_is_not_applied(self):
        assert replica_ack.AckResult("c0ffee00", []).summary()["outcome"] == "not_applied"

    def test_a_replica_that_started_after_the_count_is_counted(self):
        r = replica_ack.AckResult("c0ffee00", ["a"], {"a": ack("a"), "late": ack("late")})
        assert r.summary()["replicas"] == 2


class TestAcceptAnswer:
    def test_only_this_actions_first_well_formed_answer_per_replica(self):
        answers = {}
        good = json.dumps({"correlation_id": "c0ffee00", "action": "redis_recycle",
                           "instance_id": "a", "applied": True,
                           "recycle": {"previous_client_id": 1, "client_id": 2}})
        assert replica_ack.accept_answer(good, "c0ffee00", answers)
        assert not replica_ack.accept_answer(good, "c0ffee00", answers), "a duplicate"
        other = good.replace("c0ffee00", "deadbeef")
        assert not replica_ack.accept_answer(other, "c0ffee00", answers), "another action's"
        assert not replica_ack.accept_answer("{not json", "c0ffee00", answers)
        assert not replica_ack.accept_answer(
            json.dumps({"correlation_id": "c0ffee00", "instance_id": "b"}), "c0ffee00", answers
        )
        assert list(answers) == ["a"]


# ---------------------------------------------------------------------------
# The endpoints: audit after the acknowledgement
# ---------------------------------------------------------------------------


@pytest.fixture
def harness():
    from app.api.v1.endpoints.admin.system_ops import create_system_ops_router

    h = build_admin_harness([create_system_ops_router(BrutorLogger("replica-ack-tests"))])
    yield h
    h.close()


def audit_rows(h):
    s = h.Factory()
    try:
        return s.query(SystemOperationLog).order_by(SystemOperationLog.created_at).all()
    finally:
        s.close()


def fake_collector(h, calls, answers_for):
    """A collector that records what it was sent and checks, at the moment
    the replicas would answer, that no audit row exists yet."""

    def collect(channel, wire, **_kw):
        assert audit_rows(h) == [], "the audit row is written only after the acknowledgement"
        calls.append((channel, wire))
        expected, answers = answers_for(channel)
        return replica_ack.AckResult("c0ffee00", expected, answers)

    return collect


class TestCounterReset:
    def test_the_answer_and_the_audit_row_carry_the_count(self, harness, monkeypatch):
        calls = []
        monkeypatch.setattr(
            replica_ack, "collect_sync",
            fake_collector(harness, calls, lambda _c: (["a", "lost"], {"a": ack("a", shared={"outcome": "applied", "removed": 3}, local_removed=0)})),
        )
        with community_principals():  # who operates the installation is told the names
            r = harness.client.post(
                "/v1/admin/system/counters/reset",
                json={"scope": "group", "id": "group-default-t1", "limit_types": ["llm_request_rate"],
                      "reason": "load test"},
                headers=harness.headers("t1"),
            )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "partial"
        assert body["acknowledgement"]["replicas"] == 2
        assert body["acknowledgement"]["applied"] == 1
        assert body["acknowledgement"]["missing"] == ["lost"]
        assert calls == [(CHANNEL_COUNTERS_RESET, {
            "tenant_id": "t1", "scope": "group", "id": "group-default-t1",
            "limit_types": ["llm_request_rate"],
        })]
        rows = audit_rows(harness)
        assert len(rows) == 1
        assert rows[0].action == "counter_reset"
        assert rows[0].payload["acknowledgement"]["outcome"] == "partial", "the row says so"
        assert rows[0].payload["acknowledgement"]["missing"] == ["lost"]
        assert rows[0].payload["reason"] == "load test"

    def test_a_subject_of_another_tenant_is_refused_and_nothing_is_sent(self, harness, monkeypatch):
        calls = []
        monkeypatch.setattr(replica_ack, "collect_sync", fake_collector(harness, calls, lambda _c: ([], {})))
        for body in (
            {"scope": "group", "id": "group-default-t2"},
            {"scope": "tenant", "id": "t2"},
            {"scope": "model", "id": "nope"},
        ):
            r = harness.client.post("/v1/admin/system/counters/reset", json=body, headers=harness.headers("t1"))
            assert r.status_code == 404, (body, r.text)
        assert calls == [] and audit_rows(harness) == []

    def test_what_no_replica_keeps_state_for_is_refused(self, harness, monkeypatch):
        calls = []
        monkeypatch.setattr(replica_ack, "collect_sync", fake_collector(harness, calls, lambda _c: ([], {})))
        for body in (
            {"scope": "user", "id": "u1"},
            {"scope": "group", "id": "group-default-t1", "limit_types": ["llm_concurrent"]},
            {"scope": "group", "id": "group-default-t1", "limit_types": ["mcp_session_rate"]},
            {"scope": "group", "id": "g:1"},
        ):
            r = harness.client.post("/v1/admin/system/counters/reset", json=body, headers=harness.headers("t1"))
            assert r.status_code == 422, (body, r.text)
        assert calls == []

    def test_nothing_sent_is_503_and_no_audit_row(self, harness, monkeypatch):
        def unavailable(*_a, **_kw):
            raise replica_ack.AcknowledgementUnavailable("connection refused")

        monkeypatch.setattr(replica_ack, "collect_sync", unavailable)
        r = harness.client.post(
            "/v1/admin/system/counters/reset",
            json={"scope": "tenant", "id": "t1"},
            headers=harness.headers("t1"),
        )
        assert r.status_code == 503, r.text
        assert audit_rows(harness) == []


class TestReleaseAndRecycle:
    def test_a_release_is_acknowledged_like_a_reset(self, harness, monkeypatch):
        calls = []
        monkeypatch.setattr(replica_ack, "collect_sync", fake_collector(harness, calls, lambda _c: (["a"], {"a": ack("a")})))
        r = harness.client.post(
            "/v1/admin/system/counters/release-cooldown",
            json={"scope": "group", "id": "group-default-t1"},
            headers=harness.headers("t1"),
        )
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "applied"
        assert calls[0][1]["release_cooldown"] is True
        rows = audit_rows(harness)
        assert rows[0].action == "cooldown_release"
        assert rows[0].payload["acknowledgement"]["applied"] == 1

    def test_a_redis_recycle_reopens_every_replicas_connection(self, harness, monkeypatch):
        calls = []
        recycled = ack("a", recycle={"previous_client_id": 7, "client_id": 9})
        monkeypatch.setattr(replica_ack, "collect_sync", fake_collector(harness, calls, lambda _c: (["a", "b"], {"a": recycled})))
        # The gateway replicas serve every tenant: the recycle is the operator's,
        # here the administrator of an installation without a system administrator.
        headers = harness.headers("t1")
        with community_principals():
            r = harness.client.post(
                "/v1/admin/system/connections/recycle",
                json={"kind": "redis", "reason": "failover"},
                headers=headers,
            )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "partial" and body["kind"] == "redis"
        assert body["detail"] == "1 of 2 gateway replicas reopened their Redis connection."
        assert body["acknowledgement"]["missing"] == ["b"]
        assert calls == [(CHANNEL_REDIS_RECYCLE, {})]
        rows = audit_rows(harness)
        assert rows[0].action == "pool_reconnect" and rows[0].scope_id == "redis"
        assert rows[0].payload["acknowledgement"]["replica_answers"][0]["recycle"] == {
            "previous_client_id": 7, "client_id": 9,
        }

    def test_the_redis_pool_is_recyclable(self, harness, monkeypatch):
        monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
        with community_principals():
            r = harness.client.get("/v1/admin/system/connections", headers=harness.headers("t1"))
        assert r.status_code == 200, r.text
        redis = [p for p in r.json()["pools"] if p["kind"] == "redis"]
        assert redis[0]["recyclable"] is True


# ---------------------------------------------------------------------------
# The collector, on Postgres, with replicas played by threads
# ---------------------------------------------------------------------------

pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="the acknowledgement collector needs Postgres; set BRUTOR_PG_TESTS=1",
)


class FakeReplica(threading.Thread):
    """Plays a gateway replica: a connection named `brutor-core/<id>`,
    LISTEN on the action channels, an answer per action (or none)."""

    def __init__(self, url: str, answers: bool = True):
        super().__init__(daemon=True)
        self.instance_id = uuid.uuid4().hex
        self.answers = answers
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.url = url

    def run(self):
        conn = psycopg2.connect(self.url, application_name=f"brutor-core/{self.instance_id}")
        conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
        with conn.cursor() as cur:
            cur.execute(f'LISTEN "{CHANNEL_COUNTERS_RESET}"')
        self.ready.set()
        import select

        while not self.stop.is_set():
            if select.select([conn], [], [], 0.1) == ([], [], []):
                continue
            conn.poll()
            while conn.notifies:
                n = conn.notifies.pop(0)
                if not self.answers:
                    continue
                req = json.loads(n.payload)
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_notify(%s, %s)", (CHANNEL_SYSTEM_ACK, json.dumps({
                        "correlation_id": req["correlation_id"], "action": "counters_reset",
                        "instance_id": self.instance_id, "applied": True,
                        "shared": {"outcome": "applied", "removed": 1}, "local_removed": 0,
                    })))
        conn.close()


@pytest.fixture
def pg_database():
    from tests.pg_test_url import pg_test_url
    from sqlalchemy.engine import make_url

    base = pg_test_url()
    name = f"replica_ack_{uuid.uuid4().hex[:10]}"
    admin = psycopg2.connect(base)
    admin.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
    with admin.cursor() as cur:
        cur.execute(f'CREATE DATABASE "{name}" TEMPLATE template0')
    url = make_url(base).set(database=name).render_as_string(hide_password=False)
    yield url
    with admin.cursor() as cur:
        cur.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    admin.close()


@pg
def test_the_collector_counts_the_live_replicas_and_names_the_silent_one(pg_database):
    replicas = [FakeReplica(pg_database), FakeReplica(pg_database), FakeReplica(pg_database, answers=False)]
    for r in replicas:
        r.start()
        assert r.ready.wait(10)
    try:
        result = replica_ack.collect_sync(
            CHANNEL_COUNTERS_RESET,
            {"tenant_id": "t1", "scope": "group", "id": "g1"},
            deadline_ms=1500,
            database_url=pg_database,
        )
    finally:
        for r in replicas:
            r.stop.set()
    s = result.summary()
    assert sorted(result.expected) == sorted(r.instance_id for r in replicas)
    assert (s["replicas"], s["acknowledged"], s["applied"], s["outcome"]) == (3, 2, 2, "partial")
    assert s["missing"] == [replicas[2].instance_id]


@pg
def test_the_collector_returns_as_soon_as_every_replica_answered(pg_database):
    import time

    replicas = [FakeReplica(pg_database), FakeReplica(pg_database)]
    for r in replicas:
        r.start()
        assert r.ready.wait(10)
    try:
        started = time.monotonic()
        result = replica_ack.collect_sync(
            CHANNEL_COUNTERS_RESET,
            {"tenant_id": "t1", "scope": "tenant", "id": "t1"},
            deadline_ms=10_000,
            database_url=pg_database,
        )
        elapsed = time.monotonic() - started
    finally:
        for r in replicas:
            r.stop.set()
    assert result.summary()["outcome"] == "applied"
    assert elapsed < 5, f"did not wait out the deadline: {elapsed:.1f}s"


# ---------------------------------------------------------------------------
# The Redis card shows what the gateway replicas see
# ---------------------------------------------------------------------------


class TestRedisCard:
    def _alert(self, h, *, degraded: bool, seen_ago_s: int = 0, status: str = "active"):
        from datetime import datetime, timedelta, timezone

        from app.database.models.system_alert import SystemAlert

        now = datetime.now(timezone.utc)

        def seed(s):
            s.add(SystemAlert(
                id=f"sysalert-{uuid.uuid4().hex[:12]}", severity="critical",
                category="downstream_cache", source="cache.redis",
                error_code="limits_store_unavailable",
                title="Calls are refused: the usage limits on Redis cannot be reached",
                message="the usage limits store (Redis at REDIS_URL) cannot be reached",
                context={"mode": "divide_by_replicas" if degraded else "refuse",
                         "degraded": degraded, "replicas": 2,
                         "unreachable_since": "2026-11-22T10:00:00Z"},
                status=status, first_seen_at=now, last_seen_at=now - timedelta(seconds=seen_ago_s),
                occurrence_count=1,
                dedup_key=f"global|downstream_cache|cache.redis|limits_store_unavailable|{uuid.uuid4().hex}",
            ))

        h.seed(seed)

    def _card(self, h):
        from app.services.system_ops.overview import dependency_card, with_limits_store

        card = dependency_card(kind="redis", card_id="redis", label="Redis", status="healthy",
                               detail="PING OK", latency_ms=1, target_route="system-connections")
        s = h.Factory()
        try:
            return with_limits_store(s, card)
        finally:
            s.close()

    def test_a_healthy_ping_is_down_while_a_replica_refuses(self, harness):
        assert self._card(harness)["status"] == "healthy"
        self._alert(harness, degraded=False)
        card = self._card(harness)
        assert card["status"] == "down"
        assert "since 2026-11-22T10:00:00Z" in card["detail"] and "PING OK" in card["detail"]

    def test_degraded_while_replicas_admit_their_share(self, harness):
        self._alert(harness, degraded=True)
        assert self._card(harness)["status"] == "degraded"

    def test_an_alert_no_replica_raises_any_more_is_over(self, harness):
        self._alert(harness, degraded=False, seen_ago_s=300)
        assert self._card(harness)["status"] == "healthy"
        self._alert(harness, degraded=False, status="resolved")
        assert self._card(harness)["status"] == "healthy"
