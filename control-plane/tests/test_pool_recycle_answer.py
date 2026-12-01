# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A pool recycle that fails answers what failed, never the exception's text:
a driver's error can name the database host, the user, or the DSN. The text
goes to the Control Plane's log (CodeQL py/stack-trace-exposure, public
alert 24).
"""

from __future__ import annotations

from app.core.logging_system import BrutorLogger
from app.services.system_ops import connections

SECRET = "postgresql://brutor:hunter2-secret@db.internal:5432/brutor"


def test_a_failed_dispose_answers_without_the_exception_text(monkeypatch):
    import app.database as database

    def broken_dispose(*_a, **_k):
        raise RuntimeError(f"could not close {SECRET}")

    monkeypatch.setattr(database.engine, "dispose", broken_dispose)
    result = connections.recycle_pool(db=None, kind="postgres", logger=BrutorLogger("test-recycle"))
    assert result["status"] == "error"
    assert "hunter2" not in result["detail"] and "db.internal" not in result["detail"]
    # What failed, and where the cause is.
    assert "RuntimeError" in result["detail"]
    assert "log" in result["detail"]
