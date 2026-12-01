# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`GET /v1/admin/proxy-logs/health` answers without authentication (liveness),
so it answers the status and nothing else: never a log count, a timestamp of
a row, an error rate or any other figure across tenants (the rows of every
tenant are in the one table), whoever asks. What it says of a failure is
the status, never the exception's text: a database error can name the host,
the user, the SQL (CodeQL py/stack-trace-exposure, public alert 22). And a
working database answers healthy: the probe is `SELECT 1` as SQLAlchemy 2
takes it.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.proxy_logs import create_unified_proxy_logs_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.proxy_log import ProxyLog
from app.services.proxy_log_service import UnifiedProxyLogService
from tests.admin_endpoint_harness import build_admin_harness

SECRET = "connection to db.internal (user brutor, password hunter2) refused"

# The whole answer, healthy or not.
KEYS = {"status", "timestamp"}


def _harness(service):
    return build_admin_harness(
        [create_unified_proxy_logs_admin_router(logger=BrutorLogger("test-plh"), log_service=service)],
        logger_name="test-plh",
    )


@pytest.fixture()
def real():
    h = _harness(UnifiedProxyLogService(BrutorLogger("test-plh")))
    yield h
    h.close()


def _seed_two_tenants(h):
    now = datetime.now(timezone.utc)

    def fn(s):
        for i, (tenant, ok, age) in enumerate(
            [("t1", True, 5), ("t1", False, 7), ("t2", True, 60 * 24 * 3), ("t2", False, 11)]
        ):
            s.add(ProxyLog(
                id=f"plog-{uuid.uuid4().hex[:12]}",
                tenant_id=tenant,
                proxy_type="llm",
                end_user_session_id=f"sess-{i}",
                http_method="POST",
                endpoint="/v1/proxy/llm/chat/completions",
                success=ok,
                timestamp=now - timedelta(minutes=age),
                created_at=now - timedelta(minutes=age),
            ))

    h.seed(fn)


def test_a_working_database_answers_healthy(real):
    r = real.client.get("/v1/admin/proxy-logs/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy" and set(body) == KEYS, body


@pytest.mark.parametrize("signed_in", [False, True])
def test_the_answer_carries_no_count_and_nothing_of_a_tenant(real, signed_in):
    """Rows of two tenants, two failures in four, one row three days old:
    none of it shows, to anonymous callers or to a tenant administrator."""
    _seed_two_tenants(real)
    r = real.client.get("/v1/admin/proxy-logs/health", headers=real.headers("t1") if signed_in else {})
    assert r.status_code == 200
    body = r.json()
    assert set(body) == KEYS, body
    assert body["status"] == "healthy"
    # A healthy logging system that saw failures and an old row is still
    # healthy: the status is about the logging system answering, never
    # about what the tenants logged.
    for tenant in ("t1", "t2"):
        assert tenant not in r.text
    # No figure: the timestamp is the only digits in the answer.
    assert not re.search(r"\d", r.text.replace(body["timestamp"], "")), r.text
    for word in ("total", "logs", "errors", "error_rate", "oldest", "newest", "issues", "storage"):
        assert word not in body


def test_a_failing_database_answers_without_the_exception_text(real, monkeypatch):
    from sqlalchemy.orm import Session

    def broken(self, *a, **k):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(Session, "execute", broken)
    r = real.client.get("/v1/admin/proxy-logs/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "unhealthy" and set(body) == KEYS, body
    assert "hunter2" not in r.text and "db.internal" not in r.text


def test_a_raising_service_answers_without_the_exception_text():
    class Raising(UnifiedProxyLogService):
        async def get_system_health(self, db):
            raise RuntimeError(SECRET)

    h = _harness(Raising(BrutorLogger("test-plh")))
    try:
        r = h.client.get("/v1/admin/proxy-logs/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "unhealthy" and set(body) == KEYS, body
        assert "hunter2" not in r.text and "db.internal" not in r.text
        assert "RuntimeError" not in r.text
    finally:
        h.close()
