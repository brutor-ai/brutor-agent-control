# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`run_policy_decisions` builds and round-trips on SQLite (the test harnesses) while its
Postgres DDL stays an integer array with every CHECK; the Postgres half needs
BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateTable

from app.database import Base
from tests.admin_endpoint_harness import throwaway_pg_database
from app.database.models.run_policy_decision import RunPolicyDecision

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)


def _row(**over):
    row = dict(tenant_id="t1", root_task_id="r1", seq=3, proxy_log_id="pl1", ai_system_id="sys-1",
               policy_id="kyc-first", policy_version=1, kind="requires", verdict="deny", mode="enforce",
               reason="no_event", relied_on_seqs=[1, 2], decided_at=NOW)
    row.update(over)
    return RunPolicyDecision(**row)


def test_the_whole_metadata_builds_on_sqlite():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    tables = set(inspect(engine).get_table_names())
    assert "run_policy_decisions" in tables
    assert {t for t in Base.metadata.tables} <= tables


@pytest.mark.parametrize("seqs", [[], [1], [1, 2, 99_999], list(range(1, 65))])
def test_a_decision_round_trips_on_sqlite(seqs):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(_row(relied_on_seqs=seqs))
        s.commit()
        got = s.query(RunPolicyDecision).one()
        assert got.relied_on_seqs == seqs and got.to_dict()["relied_on_seqs"] == seqs
    with engine.connect() as c:
        raw = c.execute(text("SELECT relied_on_seqs FROM run_policy_decisions")).scalar_one()
    assert raw == str(seqs).replace(" ", "") or raw == str(seqs)


def test_sqlite_still_holds_the_portable_checks():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        s.add(_row(verdict="maybe"))
        with pytest.raises(IntegrityError):
            s.commit()


def test_the_postgres_ddl_is_an_integer_array_with_every_check():
    ddl = str(CreateTable(RunPolicyDecision.__table__).compile(dialect=postgresql.dialect()))
    assert "relied_on_seqs INTEGER[] NOT NULL" in ddl
    for name in ("ck_run_policy_decisions_relied", "ck_run_policy_decisions_policy_id",
                 "ck_run_policy_decisions_reason", "ck_run_policy_decisions_verdict"):
        assert name in ddl
    assert "cardinality(relied_on_seqs) <= 64 AND 1 <= ALL (relied_on_seqs)" in ddl


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres; set BRUTOR_PG_TESTS=1")
class TestOnPostgres:
    @pytest.fixture()
    def engine(self):
        # A database of its own, dropped afterwards: nothing is created in
        # the server's `postgres` database.
        for url in throwaway_pg_database("run_policy_decisions_portable"):
            engine = create_engine(url.replace("postgresql://", "postgresql+psycopg2://", 1))
            RunPolicyDecision.__table__.create(engine)
            yield engine
            engine.dispose()

    def test_it_is_a_real_array_and_round_trips(self, engine):
        with Session(engine) as s:
            s.add(_row(relied_on_seqs=[1, 2]))
            s.commit()
            assert s.query(RunPolicyDecision).one().relied_on_seqs == [1, 2]
        with engine.connect() as c:
            assert c.execute(text(
                "SELECT data_type FROM information_schema.columns WHERE table_name='run_policy_decisions' "
                "AND column_name='relied_on_seqs'")).scalar_one() == "ARRAY"

    @pytest.mark.parametrize("seqs", [list(range(1, 66)), [0], [100_001]])
    def test_the_relied_check_stays_strict(self, engine, seqs):
        with Session(engine) as s:
            s.add(_row(relied_on_seqs=seqs))
            with pytest.raises(IntegrityError):
                s.commit()
