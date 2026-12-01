# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The cost day close reads the gateways' audit watermarks from a real Redis
(the throwaway one `TEST_REDIS_URL` names; skipped without it): the lowest
live replica's, a replica gone drops out when its lease ends, rows on the
shared spool vouch for nothing."""

import os
from datetime import datetime, timedelta, timezone

import pytest

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from app.services import cost_rollup  # noqa: E402


def _ms(moment: datetime) -> bytes:
    return str(int(moment.timestamp() * 1000)).encode()


@pytest.mark.skipif(not os.environ.get("TEST_REDIS_URL"), reason="needs TEST_REDIS_URL (a throwaway Redis)")
def test_on_real_redis_a_lagging_replica_holds_the_day_and_a_gone_one_lapses():
    import time
    import uuid

    import redis

    client = redis.Redis.from_url(os.environ["TEST_REDIS_URL"])
    p = cost_rollup.WATERMARK_PREFIX
    run = uuid.uuid4().hex
    lagging, gone = f"{p}lag-{run}", f"{p}gone-{run}"
    others = [k for k in client.scan_iter(match=p + "*") if k.decode() not in (lagging, gone)]
    if others:
        client.delete(*others)
    for key in cost_rollup.AUDIT_SPOOL_KEYS:
        client.delete(key)
    now = datetime.now(timezone.utc)
    end_of_yesterday = cost_rollup.day_start(cost_rollup.day_of(now))
    try:
        client.set(lagging, _ms(end_of_yesterday - timedelta(minutes=1)), px=60_000)
        client.set(gone, _ms(end_of_yesterday - timedelta(hours=2)), px=300)
        through = cost_rollup.written_through(client, now)
        assert through == end_of_yesterday - timedelta(hours=2)
        time.sleep(0.6)
        through = cost_rollup.written_through(client, now)
        assert through == end_of_yesterday - timedelta(minutes=1), "the gone replica lapsed"
        assert not cost_rollup._past(through, cost_rollup.day_of(now) - timedelta(days=1))
        client.set(lagging, _ms(now), px=60_000)
        through = cost_rollup.written_through(client, now)
        assert cost_rollup._past(through, cost_rollup.day_of(now) - timedelta(days=1))
        client.rpush(cost_rollup.AUDIT_SPOOL_KEYS[0], b"{}")
        assert cost_rollup.written_through(client, now) is None, "rows on the spool"
    finally:
        client.delete(lagging, gone, *cost_rollup.AUDIT_SPOOL_KEYS)
        client.close()
