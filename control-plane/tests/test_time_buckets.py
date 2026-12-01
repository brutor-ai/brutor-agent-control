# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""`app.services.time_buckets`: the UTC hour of a timestamp, on SQLite (here)
and on Postgres (when BRUTOR_PG_TESTS=1), read back as an aware UTC datetime."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import Column, DateTime, Integer, MetaData, Table, create_engine, select
from sqlalchemy.orm import Session

from app.services.time_buckets import bucket_start, hour_bucket
from tests.admin_endpoint_harness import throwaway_pg_database

HOUR = datetime(2026, 11, 26, 9, 0, tzinfo=timezone.utc)


# Postgres too when the run has one (BRUTOR_PG_TESTS=1).
@pytest.fixture(params=["sqlite"] + (["postgresql"] if os.environ.get("BRUTOR_PG_TESTS") == "1" else []))
def db(request):
    if request.param == "sqlite":
        urls = iter(["sqlite:///:memory:"])
    else:
        urls = throwaway_pg_database("time_buckets")
    for url in urls:
        assert url is not None
        engine = create_engine(url, future=True)
        try:
            with Session(engine) as s:
                yield s
        finally:
            engine.dispose()


def test_the_rows_of_one_utc_hour_share_its_start(db):
    t = Table("tb_rows", MetaData(), Column("id", Integer, primary_key=True), Column("at", DateTime(timezone=True)))
    t.create(db.get_bind())
    paris = timezone(timedelta(hours=1))
    db.execute(t.insert(), [
        {"id": 1, "at": HOUR + timedelta(minutes=1)},
        {"id": 2, "at": HOUR + timedelta(minutes=59, seconds=59)},
        {"id": 3, "at": HOUR + timedelta(hours=1)},
    ])
    if db.get_bind().dialect.name == "postgresql":
        # An instant written with another offset is still bucketed by its UTC hour.
        db.execute(t.insert(), [{"id": 4, "at": (HOUR + timedelta(minutes=30)).astimezone(paris)}])
    bucket = hour_bucket(db, t.c.at).label("bucket")
    rows = db.execute(select(bucket, t.c.id).order_by(t.c.id)).all()
    starts = {r.id: bucket_start(r.bucket) for r in rows}
    assert starts[1] == starts[2] == HOUR
    assert starts[3] == HOUR + timedelta(hours=1)
    assert starts.get(4, HOUR) == HOUR
    assert all(s.tzinfo is not None and s.utcoffset() == timedelta(0) for s in starts.values())


def test_a_bucket_value_reads_back_as_aware_utc():
    assert bucket_start(None) is None
    assert bucket_start("2026-11-26 09:00:00") == HOUR
    assert bucket_start(datetime(2026, 11, 26, 9, 0)) == HOUR
    assert bucket_start(datetime(2026, 11, 26, 10, 0, tzinfo=timezone(timedelta(hours=1)))) == HOUR
    assert bucket_start(HOUR).isoformat() == "2026-11-26T09:00:00+00:00"
