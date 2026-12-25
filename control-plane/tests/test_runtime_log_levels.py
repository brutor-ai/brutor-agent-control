# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Runtime log levels are kept in their own table, `runtime_log_levels`: the
module, the level, who set it and when.

* An override for every replica (`scope: all`) is stored; one for this
  replica only (`scope: self`) changes this process and is not stored, so a
  restart does not spread it to every replica.
* `GET /v1/admin/system/logs/levels` reports the stored level and who set it.
* At start the stored overrides are applied to the process's loggers.
* Nothing of it is written to `scheduler_runtime_state`.

On SQLite always, and on Postgres (the production dialect) with
`BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import logging
import uuid

import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.database.models.runtime_log_level import RuntimeLogLevel
from app.database.models.scheduler_runtime_state import SchedulerRuntimeState
from app.services.system_ops.logs import (
    apply_persisted_log_levels,
    get_log_levels,
    set_log_level,
)
from tests.admin_endpoint_harness import throwaway_installed_pg_database


@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def engine(request):
    if request.param == "sqlite":
        eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                            poolclass=StaticPool, future=True)
        Base.metadata.create_all(eng, tables=[RuntimeLogLevel.__table__, SchedulerRuntimeState.__table__])
        yield eng
        eng.dispose()
        return
    for url in throwaway_installed_pg_database("log_levels"):
        if url is None:
            pytest.skip("needs Postgres; set BRUTOR_PG_TESTS=1")
        eng = create_engine(url, future=True)
        yield eng
        eng.dispose()


@pytest.fixture
def db(engine):
    s = sessionmaker(bind=engine)()
    yield s
    s.rollback()
    s.execute(RuntimeLogLevel.__table__.delete())
    s.execute(SchedulerRuntimeState.__table__.delete())
    s.commit()
    s.close()


@pytest.fixture
def module(monkeypatch):
    """A logger of its own, on the list of those that take a level."""
    from app.services.system_ops import logs

    name = f"brutor-test-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(logs, "KNOWN_LOG_MODULES", (*logs.KNOWN_LOG_MODULES, name))
    yield name
    logging.getLogger(name).setLevel(logging.NOTSET)


def _row(db, module):
    return db.execute(select(RuntimeLogLevel).where(RuntimeLogLevel.module == module)).scalar_one_or_none()


def test_the_table_has_the_columns_an_override_needs(db):
    cols = {c["name"] for c in inspect(db.get_bind()).get_columns("runtime_log_levels")}
    assert {"module", "level", "set_by", "set_at"} <= cols


def test_an_override_for_every_replica_is_stored_with_who_set_it(db, module):
    set_log_level(db, module=module, level="debug", actor_id="adm-1", persist=True)
    row = _row(db, module)
    assert (row.level, row.set_by) == ("debug", "adm-1")
    assert row.set_at is not None
    assert logging.getLogger(module).level == logging.DEBUG


def test_a_second_override_replaces_the_first(db, module):
    set_log_level(db, module=module, level="debug", actor_id="adm-1", persist=True)
    set_log_level(db, module=module, level="warning", actor_id="adm-2", persist=True)
    row = _row(db, module)
    assert (row.level, row.set_by) == ("warn", "adm-2")


def test_an_override_for_this_replica_only_is_not_stored(db, module):
    set_log_level(db, module=module, level="error", actor_id="adm-1", persist=False)
    assert _row(db, module) is None
    assert logging.getLogger(module).level == logging.ERROR


def test_nothing_is_written_to_the_scheduler_table(db, module):
    set_log_level(db, module=module, level="debug", actor_id="adm-1", persist=True)
    assert db.execute(select(SchedulerRuntimeState)).scalars().all() == []


def test_the_listing_reports_the_stored_level_and_who_set_it(db, module):
    set_log_level(db, module=module, level="debug", actor_id="adm-7", persist=True)
    entry = next(e for e in get_log_levels(db) if e["module"] == module)
    assert entry["override_level"] == "debug"
    assert entry["override_by"] == "adm-7"
    assert entry["override_at"]


def test_stored_overrides_are_applied_at_start(db, module):
    set_log_level(db, module=module, level="debug", actor_id="adm-1", persist=True)
    logging.getLogger(module).setLevel(logging.NOTSET)  # a fresh process
    applied = apply_persisted_log_levels(db)
    assert applied.get(module) == "debug"
    assert logging.getLogger(module).level == logging.DEBUG


def test_a_stored_level_that_is_not_a_level_is_skipped_at_start(db, module, caplog):
    db.add(RuntimeLogLevel(module=module, level="loud", set_by="x"))
    try:
        db.commit()
    except Exception:
        # Postgres refuses it outright (the column's check): nothing to apply.
        db.rollback()
        assert _row(db, module) is None
        return
    applied = apply_persisted_log_levels(db)
    assert module not in applied
    assert logging.getLogger(module).level == logging.NOTSET


def test_unknown_level_is_refused_and_nothing_is_stored(db, module):
    with pytest.raises(ValueError):
        set_log_level(db, module=module, level="verbose", actor_id="adm-1", persist=True)
    assert _row(db, module) is None


def test_a_level_stored_by_another_replica_reaches_this_one(db, module):
    from datetime import datetime, timedelta, timezone

    from app.services.system_ops import logs

    apply_persisted_log_levels(db)  # this replica at start
    # Another replica stores a level: a row this process has not applied.
    db.add(RuntimeLogLevel(module=module, level="error", set_by="adm-9",
                           set_at=datetime.now(timezone.utc) + timedelta(seconds=1)))
    db.commit()
    assert logs.apply_persisted_log_levels(db, changed_only=True) == {module: "error"}
    assert logging.getLogger(module).level == logging.ERROR
    # Nothing changed since: nothing is applied again.
    assert module not in logs.apply_persisted_log_levels(db, changed_only=True)


def test_a_level_for_this_replica_only_holds_until_a_level_is_stored_again(db, module):
    from app.services.system_ops import logs

    set_log_level(db, module=module, level="info", actor_id="adm-1", persist=True)
    set_log_level(db, module=module, level="debug", actor_id="adm-1", persist=False)
    assert module not in logs.apply_persisted_log_levels(db, changed_only=True)
    assert logging.getLogger(module).level == logging.DEBUG
    set_log_level(db, module=module, level="warn", actor_id="adm-2", persist=True)
    assert logging.getLogger(module).level == logging.WARNING


def test_the_sync_loop_applies_and_survives_a_failed_read(module):
    import asyncio

    from app.services.system_ops import logs

    calls = {"n": 0}

    class _Db:
        def close(self):
            pass

    def factory():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("database down")
        return _Db()

    seen = []

    def fake_apply(db, *, changed_only=False):
        assert changed_only
        seen.append(db)
        logging.getLogger(module).setLevel(logging.ERROR)
        return {module: "error"}

    async def run():
        orig = logs.apply_persisted_log_levels
        logs.apply_persisted_log_levels = fake_apply
        try:
            task = asyncio.create_task(logs.sync_loop(factory, every=0.01))
            for _ in range(200):
                await asyncio.sleep(0.01)
                if seen:
                    break
            task.cancel()
        finally:
            logs.apply_persisted_log_levels = orig

    asyncio.run(run())
    assert calls["n"] >= 2 and seen
    assert logging.getLogger(module).level == logging.ERROR
