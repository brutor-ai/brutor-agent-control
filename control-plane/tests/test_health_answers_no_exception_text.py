# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane's health answers say what is unhealthy, never an
exception's text: a database error can name the host, the user, the SQL.
The text goes to the log (CodeQL py/stack-trace-exposure, public alert 23).
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints import service_info
from app.core.logging_system import BrutorLogger
from app.services.config_manager import ConfigManager
from tests.admin_endpoint_harness import build_admin_harness

SECRET = "connection to db.internal (user brutor, password hunter2) refused"


@pytest.fixture()
def h(monkeypatch):
    harness = build_admin_harness(
        [service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-health"))],
        logger_name="test-health",
    )
    yield harness
    harness.close()


def _session_failing_on_execute(real_get_db):
    def override():
        for s in real_get_db():
            def execute(*_a, **_k):
                raise RuntimeError(SECRET)

            s.execute = execute
            yield s

    return override


# The whole answer: the status and the time. Never a component list, a tenant,
# a count, and nothing that fingerprints the build (no version, service name or
# uptime on a route anyone can reach; the signed-in `/` has the version).
HEALTHY_KEYS = {"status", "timestamp"}


def test_a_failing_database_answers_degraded_without_the_exception_text(h):
    from app.database import get_db

    h.app.dependency_overrides[get_db] = _session_failing_on_execute(h.app.dependency_overrides[get_db])
    r = h.client.get("/v1/health")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "degraded" and body["database"] == "unhealthy"
    assert set(body) == HEALTHY_KEYS | {"database"}
    assert "hunter2" not in r.text and "db.internal" not in r.text


@pytest.mark.parametrize("signed_in", [False, True])
def test_the_answer_is_the_status_whoever_asks(h, monkeypatch, signed_in):
    """There is no detailed answer: a credential, valid or not, changes nothing.
    Even were an administrator resolved, the answer stays the status."""
    import types

    from app.core.admin_user import dependencies

    async def an_admin(*_a, **_k):
        return types.SimpleNamespace(tenant_id="t1", id="admin-t1")

    monkeypatch.setattr(dependencies, "get_current_admin", an_admin)
    r = h.client.get("/v1/health", headers=h.headers("t1") if signed_in else {})
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == HEALTHY_KEYS, body
    assert body["status"] == "healthy"
    assert body["timestamp"].endswith("Z") and "+00:00" not in body["timestamp"]
    assert "t1" not in r.text


@pytest.mark.parametrize("prefix", ["", "/v1"])
@pytest.mark.parametrize("degraded", [False, True])
def test_the_unauthenticated_answer_names_no_version_service_or_uptime(prefix, degraded):
    """Served at /health and /v1/health: the status and the time (and the
    database only when degraded). A version on a route anyone can reach aids
    fingerprinting; the signed-in `/` carries it."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.database import get_db

    router = service_info.create_service_info_router(ConfigManager(), BrutorLogger("test-health"))
    app = FastAPI()
    app.include_router(router, prefix=prefix)

    class _Db:
        def execute(self, *_a, **_k):
            if degraded:
                raise RuntimeError(SECRET)

    app.dependency_overrides[get_db] = lambda: _Db()
    r = TestClient(app).get(f"{prefix}/health")
    assert r.status_code == 200, r.text
    expected = {"status", "timestamp"} | ({"database"} if degraded else set())
    assert set(r.json()) == expected
    assert r.json()["status"] == ("degraded" if degraded else "healthy")
    for leaked in ("version", "service", "uptime", "hunter2"):
        assert leaked not in r.text
