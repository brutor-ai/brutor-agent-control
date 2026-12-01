# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The principal of a recorded step is the gateway's.

The abort that holds a principal names it from the run's first row
(`app/services/run_principal.py`), and the gateway refuses what it names
(`run_identity::principal_of_row`). A difference between the two holds one
caller and lets the other through. The shared cases (`row_principal_cases`)
pin both.
"""

from __future__ import annotations

import os

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.models.proxy_log import ProxyLog
from app.services.run_principal import MAX_PRINCIPAL_LEN, first_principal, principal_of_row
from tests.run_identity_cases import section


def test_the_principal_of_a_row_is_the_gateways():
    failures = []
    for case in section("row_principal_cases"):
        got = principal_of_row(case["actor_agent_id"], case["credential_kind"], case["credential_ref"])
        if got != case["expect"]:
            failures.append(f"{case['name']}: {got!r} != {case['expect']!r}")
    assert not failures, failures


def test_the_cases_cover_every_credential_kind_the_gateway_writes():
    kinds = {c["credential_kind"] for c in section("row_principal_cases")}
    assert {"api_key", "platform_service", "workload_token", "brutor_token", "x509_svid",
            "human_session", "anonymous", None} <= kinds


def test_the_longest_principal_fits_the_held_column():
    from app.database.models.run_intervention import RunIntervention

    assert RunIntervention.__table__.c.held_principal_ref.type.length == MAX_PRINCIPAL_LEN


@pytest.fixture()
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    ProxyLog.__table__.create(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _row(db, root, at, **kw):
    db.add(ProxyLog(id=str(uuid.uuid4()), tenant_id=kw.pop("tenant_id", "t1"), proxy_type=kw.pop("proxy_type", "mcp"),
                    timestamp=at, root_task_id=root, http_method="POST", endpoint="/x",
                    http_status_code=200, success=True, end_user_session_id="s", **kw))
    db.flush()


class TestTheRunsFirstPrincipal:
    def test_the_opening_row_names_the_runs_principal(self, db):
        t0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        _row(db, "R1", t0, proxy_type="run", proxy_subtype="run_open", actor_agent_id="a1",
             credential_kind="workload_token", credential_ref="token:idp:spiffe://x")
        # A delegate's later step names another principal: the run's is still the opener's.
        _row(db, "R1", t0 + timedelta(seconds=5), actor_agent_id="a2", credential_kind="workload_token",
             credential_ref="token:idp:spiffe://y")
        assert first_principal(db, "t1", "R1") == "agent:a1"

    def test_the_first_step_names_it_when_the_run_was_not_opened(self, db):
        t0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        _row(db, "R2", t0 + timedelta(seconds=1), credential_kind="api_key", credential_ref="api_key:k9")
        _row(db, "R2", t0, credential_kind="api_key", credential_ref="api_key:k1")
        assert first_principal(db, "t1", "R2") == "api_key:k1"

    def test_a_platform_caller_has_no_principal_to_hold(self, db):
        t0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        _row(db, "R3", t0, actor_agent_id="a1", credential_kind="platform_service", credential_ref="api_key:kp")
        assert first_principal(db, "t1", "R3") is None

    def test_another_tenants_run_names_nothing(self, db):
        t0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        _row(db, "R4", t0, tenant_id="t2", credential_kind="api_key", credential_ref="api_key:k1")
        assert first_principal(db, "t1", "R4") is None
        assert first_principal(db, "t1", "nope") is None
