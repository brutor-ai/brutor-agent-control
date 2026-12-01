# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The System Operations overview names what is down, never the exception's
text: a Postgres or Redis error names internal hosts, ports, the database
user and the database (R2-rv4-3). `system:read` holders (a tenant's
auditors, the read-only role) read the overview. The card says the class
and that the log has the cause; the text goes to the log.
"""

from __future__ import annotations

import asyncio

import pytest

from app.services.system_ops import overview

SECRET = "connection to db.internal:5432 (user brutor, database ai_gateway) refused"


class _Recorder:
    def __init__(self):
        self.records = []

    def warning(self, message, context=None, **_kw):
        self.records.append((message, context or {}))

    error = warning


@pytest.fixture()
def log(monkeypatch):
    recorder = _Recorder()
    monkeypatch.setattr(overview, "logger", recorder, raising=False)
    return recorder


def _assert_no_text(card, log, kind):
    assert card["status"] == "down", card
    assert SECRET not in str(card), card
    assert "db.internal" not in card["detail"], card
    assert card["detail"] == overview.failure_detail_text("RuntimeError"), card
    assert any(SECRET in str(ctx) and ctx.get("dependency") == kind for _m, ctx in log.records), (
        "the cause is logged",
        log.records,
    )


def test_the_database_card_names_no_exception_text(log):
    class Failing:
        def execute(self, *_a, **_kw):
            raise RuntimeError(SECRET)

    card = asyncio.run(overview._probe_database(Failing()))
    _assert_no_text(card, log, "database")


def test_the_redis_card_names_no_exception_text(log, monkeypatch):
    from app.services import redis_client

    monkeypatch.setenv("REDIS_URL", "redis://db.internal:6379/0")

    def failing(*_a, **_kw):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(redis_client, "from_url", failing)
    card = asyncio.run(overview._probe_redis())
    _assert_no_text(card, log, "redis")
