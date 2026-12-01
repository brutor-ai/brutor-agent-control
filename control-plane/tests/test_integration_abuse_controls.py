# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rate limits and abuse controls of the findings ingest
(`app/services/integrations/abuse.py`).

* Each limit at its edge, its 429 and the source's Inbox item of the UTC day
  (the shared `rate_cases` run in `test_integration_findings_ingest.py`; here
  what they leave out).
* The counters as two workers hold them: two limiters, two counter sets, one
  Redis (`TEST_REDIS_URL`; the same rules per process without it).
* Both suspension rules, the suspension's audit entry and Inbox critical, the
  403 until an administrator reinstates, a reinstatement that starts the
  counters afresh, and the other credentials of the source untouched.
* The core's refusal notices (an mTLS partner's body over 64 KiB) racing on
  two workers: one suspension, one audit entry, one Inbox critical, every
  413 counted once, and the burst limit held exactly (the notices themselves
  are `tests/test_integration_refusal_notice.py`'s).

The guard is proven against a plant: a suspension that also suspends the
source's other credentials (`logs/plant-abuse-controls.log`).
"""

from __future__ import annotations

import copy
import json
import os
import threading
from datetime import datetime, timedelta, timezone

import pytest

from app.middleware.rate_limit import RateLimiter
from app.services.integrations import abuse
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import CASES, PLATFORM_KEY, TENANT, detail, partner_harness

REDIS_URL = os.environ.get("TEST_REDIS_URL")
T0 = datetime(2026, 11, 23, 11, 0, tzinfo=timezone.utc)


def _redis():
    import redis

    client = redis.Redis.from_url(REDIS_URL)
    client.flushdb()
    return client


@pytest.fixture(params=["local", "redis"])
def store(request):
    """`(make_counters, make_limiter)` over one store: two calls are two workers."""
    if request.param == "local":
        local = abuse.AbuseCounters(None)
        limiter = RateLimiter(None)
        yield (lambda: local), (lambda: limiter)
        return
    if not REDIS_URL:
        pytest.skip("TEST_REDIS_URL is not set")
    client = _redis()
    yield (lambda: abuse.AbuseCounters(client)), (lambda: RateLimiter(client))
    client.flushdb()


def test_429s_count_distinct_aligned_windows_of_a_rolling_hour(store):
    counters_a, counters_b = store[0](), store[0]()
    cred = "int-A"
    assert counters_a.note_429(cred, T0.replace(minute=1)) == 1
    assert counters_b.note_429(cred, T0.replace(minute=5)) == 1  # the same window, another worker
    assert counters_a.note_429(cred, T0.replace(minute=15)) == 2
    assert counters_b.note_429(cred, T0.replace(minute=25)) == 3
    # An hour on, the windows of 11:00 and 11:10 have left the rolling hour.
    assert counters_a.note_429(cred, T0.replace(hour=12, minute=16)) == 2
    assert counters_a.note_429("int-B", T0) == 1


def test_a_window_counts_while_its_latest_429_is_inside_the_hour(store):
    counters = store[0]()
    counters.note_429("int-A", T0.replace(minute=0))
    counters.note_429("int-A", T0.replace(minute=9))
    # 12:08: the 11:00 window's latest 429 (11:09) is still within the hour
    # (11:00 and 12:00 count).
    assert counters.note_429("int-A", T0.replace(hour=12, minute=8)) == 2
    # 12:10: it no longer is (12:00 and 12:10 count, 11:00 has left).
    assert counters.note_429("int-A", T0.replace(hour=12, minute=10)) == 2
    # The rolling hour excludes its start: a 429 at 11:09 counts until 12:09.
    assert counters.note_429("int-B", T0.replace(minute=9)) == 1
    assert counters.note_429("int-B", T0.replace(hour=12, minute=8, second=59)) == 2
    assert counters.note_429("int-C", T0.replace(minute=9)) == 1
    assert counters.note_429("int-C", T0.replace(hour=12, minute=9)) == 1


def test_rejections_count_over_ten_minutes(store):
    counters_a, counters_b = store[0](), store[0]()
    for i in range(50):
        counters_a.note_rejection("int-A", T0 + timedelta(seconds=i))
    for i in range(49):
        counters_b.note_rejection("int-A", T0 + timedelta(seconds=50 + i))
    assert counters_a.note_rejection("int-A", T0 + timedelta(seconds=100)) == 100
    assert counters_a.note_rejection("int-A", T0 + timedelta(minutes=10, seconds=1)) == 99
    assert counters_b.note_rejection("int-B", T0) == 1


def test_the_rate_limited_count_of_a_day(store):
    counters = store[0]()
    counters.note_429("int-A", T0)
    counters.note_429("int-A", T0 + timedelta(minutes=1))
    counters.note_429("int-B", T0 + timedelta(hours=2))
    at = T0 + timedelta(hours=3)
    assert counters.rate_limited(["int-A", "int-B"], at) == 3
    assert counters.rate_limited(["int-A"], T0 + timedelta(hours=24, seconds=30)) == 1
    assert counters.rate_limited(["int-A"], T0 + timedelta(hours=25)) == 0


def test_forget_starts_a_credential_afresh(store):
    counters = store[0]()
    for minute in (1, 11, 21):
        counters.note_429("int-A", T0.replace(minute=minute))
    for i in range(10):
        counters.note_rejection("int-A", T0 + timedelta(seconds=i))
    counters.forget("int-A")
    assert counters.note_429("int-A", T0.replace(minute=25)) == 1
    assert counters.note_rejection("int-A", T0 + timedelta(seconds=30)) == 1


def test_the_burst_limit_is_shared_by_two_workers(store):
    class App:
        class state:
            pass

    worker_a, worker_b = App(), App()
    worker_a.state.rate_limiter = store[1]()
    worker_b.state.rate_limiter = store[1]()
    abuse._burst_limiters.clear()
    allowed = [abuse.charge_burst(worker_a if i % 2 else worker_b, "int-A", 10).allowed for i in range(10)]
    assert all(allowed)
    over = abuse.charge_burst(worker_a, "int-A", 10)
    assert not over.allowed and 1 <= over.retry_after_seconds <= 60
    assert abuse.charge_burst(worker_b, "int-B", 10).allowed
    abuse._burst_limiters.clear()


def test_the_redis_keys_name_no_credential_and_expire():
    if not REDIS_URL:
        pytest.skip("TEST_REDIS_URL is not set")
    client = _redis()
    counters = abuse.AbuseCounters(client)
    counters.note_429("int-SECRETLY-NAMED", T0)
    counters.note_rejection("int-SECRETLY-NAMED", T0)
    keys = [k.decode() for k in client.keys("*")]
    assert keys and not any("SECRETLY" in k for k in keys)
    assert all(client.pttl(k) > 0 for k in keys)
    client.flushdb()


# ---------------------------------------------------------------------------
# Suspension, end to end
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_abuse"):
        with partner_harness(url) as h:
            yield h


RATE = {c["name"]: c for c in CASES["rate_cases"]}
SUSPENDING = RATE["rejected_abuse_the_100th_rejection_in_10_minutes_suspends"]
SEC_A = "int-01JTESTSEC0000000000000000"
SEC_B = "int-01JTESTSECB000000000000000"
SECRET_A = "brutor_int_TEST-ONLY-current-not-a-real-secret"
SECRET_B = "brutor_int_TEST-ONLY-second-credential-not-real"


def _world(h, case=SUSPENDING, **policy):
    world = copy.deepcopy(case["world"])
    # The burst limit counts real time; these tests post faster than any
    # partner may, so it is lifted unless a test sets it.
    world["source_policy"].update({"burst_per_minute": 600, **policy})
    h.reset(case["clock"])
    h.seed_world(world)
    return world


def _post(h, secret=SECRET_A, **body):
    request = copy.deepcopy(SUSPENDING["request"])
    request["body"].update({"title": "Key seen in a public paste"}, **body)
    request["headers"]["Authorization"] = f"Bearer {secret}"
    return h.post_public(request)


def _reject(h, times, secret=SECRET_A):
    """`times` rejected requests (an empty title), a second apart."""
    answers = []
    for i in range(times):
        answers.append(_post(h, secret, title="", external_id=f"r-{i}"))
        h.clock.at += timedelta(seconds=1)
    return answers


def test_the_100th_rejection_suspends_that_credential_only(harness):
    h = harness
    _world(h)
    answers = _reject(h, 100)
    assert all(a.status_code == 422 for a in answers)
    a = h.credential(SEC_A)
    assert a.suspended_reason == "rejected_abuse" and a.suspended_at is not None
    assert h.credential(SEC_B).suspended_at is None and h.credential(SEC_B).revoked_at is None
    refused = _post(h)
    assert refused.status_code == 403 and detail(refused)["code"] == "integration_credential_suspended"
    assert _post(h, SECRET_B, external_id="b-1").status_code == 201
    audits = [x for x in h.audit() if x.action == "integration_credential.suspend"]
    assert len(audits) == 1 and audits[0].resource_id == SEC_A
    assert audits[0].details["actor"] == "system:integration-guard"
    assert audits[0].details["counts"]["rejected_answers"] == 100
    item = h.items(f"integration:suspended:{SEC_A}")[0]
    assert item.severity == "critical" and item.source is None and item.health_exempt is False
    assert item.evidence["actions"] == ["Reinstate", "Revoke"]


def test_a_suspended_credential_draws_no_second_suspension(harness):
    h = harness
    _world(h)
    _reject(h, 100)
    _reject(h, 5)
    assert len([x for x in h.audit() if x.action == "integration_credential.suspend"]) == 1
    assert h.items(f"integration:suspended:{SEC_A}")[0].occurrence_count == 1


def test_without_suspend_on_abuse_nothing_is_suspended(harness):
    h = harness
    _world(h, suspend_on_abuse=False)
    _reject(h, 120)
    assert h.credential(SEC_A).suspended_at is None
    assert _post(h, external_id="ok-1").status_code == 201


def test_a_reinstated_credential_starts_afresh(harness):
    h = harness
    _world(h)
    _reject(h, 100)
    response = h.client.post(f"/v1/admin/integration-credentials/{SEC_A}/reinstate",
                             json={"reason": "the partner fixed its client"}, headers=h.h.headers(TENANT))
    assert response.status_code == 200
    assert h.items(f"integration:suspended:{SEC_A}")[0].state == "resolved"
    # One more rejection does not suspend it again: the counters started afresh.
    assert _post(h, title="", external_id="again").status_code == 422
    assert h.credential(SEC_A).suspended_at is None
    assert _post(h, external_id="ok-2").status_code == 201


def test_an_administrators_suspension_refuses_at_once_until_reinstated(harness):
    h = harness
    _world(h)
    assert _post(h, external_id="before").status_code == 201
    base = f"/v1/admin/integration-credentials/{SEC_A}"
    response = h.client.post(f"{base}/suspend", json={"reason": "the partner reported a leaked secret"},
                             headers=h.h.headers(TENANT))
    assert response.status_code == 200, response.text
    refused = _post(h, external_id="while-suspended")
    assert refused.status_code == 403, refused.text
    # Only that credential: the source's other credential still posts.
    assert _post(h, SECRET_B, external_id="other-credential").status_code == 201
    # An administrator's suspension raises no abuse item: the administrator acted.
    assert h.items(f"integration:suspended:{SEC_A}") == []
    response = h.client.post(f"{base}/reinstate", json={"reason": "secret rotated by the partner"},
                             headers=h.h.headers(TENANT))
    assert response.status_code == 200 and response.json()["state"] != "suspended"
    assert _post(h, external_id="after").status_code == 201


def test_429s_in_three_windows_suspend(harness):
    h = harness
    _world(h, burst_per_minute=1)
    assert _post(h, external_id="w-0").status_code == 201
    for minute in (1, 11):
        h.forget_burst()
        h.clock.at = h.clock.at.replace(minute=minute)
        assert _post(h, external_id=f"w-{minute}").status_code == 201
        limited = _post(h, external_id=f"w-{minute}-x")
        assert limited.status_code == 429 and detail(limited)["limit"] == "burst"
        assert h.credential(SEC_A).suspended_at is None
    h.forget_burst()
    h.clock.at = h.clock.at.replace(minute=21)
    assert _post(h, external_id="w-21").status_code == 201
    assert _post(h, external_id="w-21-x").status_code == 429
    assert h.credential(SEC_A).suspended_reason == "rate_abuse"
    assert h.credential(SEC_B).suspended_at is None
    day = h.items("integration:rate_limited:acme-sec:2026-11-23")[0]
    assert day.occurrence_count == 3 and day.evidence["limits"] == {"burst": 3}


def test_the_quota_answer_counts_toward_rate_abuse_and_raises_no_rate_item(harness):
    h = harness
    _world(h, max_open_items=1)
    assert _post(h, external_id="q-0").status_code == 201
    over = _post(h, external_id="q-1")
    assert over.status_code == 429 and detail(over)["code"] == "external_findings_quota_exceeded"
    assert h.items("integration:rate_limited:acme-sec:2026-11-23") == []


def test_the_sources_list_counts_the_429s_of_the_day(harness):
    h = harness
    _world(h, burst_per_minute=1)
    _post(h, external_id="c-0")
    _post(h, external_id="c-1")
    _post(h, external_id="c-2")
    sources = h.client.get("/v1/admin/integration-sources", headers=h.h.headers(TENANT)).json()["sources"]
    acme = next(s for s in sources if s["source_name"] == "acme-sec")
    assert acme["rate_limited_last_24h"] == 2 and acme["findings_last_24h"] == 1


def test_a_hourly_limit_names_the_credentials_and_frees_in_time(harness):
    h = harness
    _world(h, max_findings_per_hour_per_credential=2)
    assert _post(h, external_id="h-0").status_code == 201
    h.clock.at += timedelta(minutes=10)
    assert _post(h, external_id="h-1").status_code == 201
    h.clock.at += timedelta(minutes=10)
    over = _post(h, external_id="h-2")
    assert over.status_code == 429 and detail(over)["limit"] == "per_credential_hour"
    assert int(over.headers["retry-after"]) == 40 * 60
    item = h.items("integration:rate_limited:acme-sec:2026-11-23")[0]
    assert item.evidence["credential_ids"] == [SEC_A] and item.evidence["count"] == 2
    h.clock.at += timedelta(minutes=40)
    assert _post(h, external_id="h-3").status_code == 201


# ---------------------------------------------------------------------------
# The core's refusal notices racing: two workers, one Redis, one Postgres
# ---------------------------------------------------------------------------


MTLS_CASE = {c["name"]: c for c in CASES["payload_cases"]}["mtls_a_body_of_65537_bytes_is_refused_by_the_core"]
MTLS = MTLS_CASE["world"]["credentials"][0]["id"]


def _mtls_world(h, **policy):
    world = copy.deepcopy(MTLS_CASE["world"])
    world["source_policy"].update({"burst_per_minute": 600, **policy})
    h.reset(MTLS_CASE["clock"])
    h.seed_world(world)


# Two wants, two reasons: a run with Postgres and without Redis skips for
# want of Redis, which `tests/conftest.py` does not take for a want of
# Postgres (that one fails a BRUTOR_PG_TESTS=1 run).
_race_postgres = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1",
)
_race_redis = pytest.mark.skipif(not REDIS_URL, reason="TEST_REDIS_URL is not set")


def race(test):
    return _race_postgres(_race_redis(test))


def _workers():
    import redis

    from app.middleware.rate_limit import RateLimiter

    client = redis.Redis.from_url(REDIS_URL)
    client.flushdb()

    class Worker:
        def __init__(self):
            # Two workers: two limiters and two counter sets on one Redis.
            class state:
                pass

            self.state = state
            self.state.rate_limiter = RateLimiter(redis.Redis.from_url(REDIS_URL))

    abuse._burst_limiters.clear()
    abuse._counters.clear()
    return client, (Worker(), Worker())


def _race(h, workers, count, threads=8):
    """`count` notices from `threads` threads at once, alternating workers,
    each with its own database session; their answers."""
    from app.services import external_findings as ingest

    headers = {
        "authorization": f"Bearer {PLATFORM_KEY}", "x-tenant-id": TENANT,
        "x-brutor-integration-credential": MTLS, "content-type": "application/json",
    }
    raw = json.dumps({"refused": "too_large", "cap_bytes": 65536, "declared_bytes": 65537,
                      "observed_bytes": None}).encode()
    answers, lock = [], threading.Lock()
    start = threading.Barrier(threads)
    per_thread = [list(range(i, count, threads)) for i in range(threads)]

    def run(indices):
        start.wait()
        for i in indices:
            db = h.session()
            try:
                answer = ingest.account_refusal_notice(db, workers[i % 2], headers, raw, "application/json")
            finally:
                db.close()
            with lock:
                answers.append(answer.status)

    pool = [threading.Thread(target=run, args=(p,)) for p in per_thread]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    return answers


@race
def test_racing_notices_suspend_once(harness):
    h = harness
    _mtls_world(h)
    client, workers = _workers()
    try:
        answers = _race(h, workers, 160)
        assert set(answers) <= {413, 403}, answers
        assert answers.count(413) >= 100
        credential = h.credential(MTLS)
        assert credential.suspended_reason == "rejected_abuse"
        audits = [x for x in h.audit() if x.action == "integration_credential.suspend"]
        assert len(audits) == 1
        items = h.items(f"integration:suspended:{MTLS}")
        assert len(items) == 1 and items[0].occurrence_count == 1
        # Every 413 was counted, across both workers, exactly once.
        counted = abuse.AbuseCounters(client).note_rejection(MTLS, h.clock.now()) - 1
        assert counted == answers.count(413), (counted, answers.count(413))
    finally:
        client.flushdb()
        abuse._burst_limiters.clear()
        abuse._counters.clear()
        h.install_limiter()


@race
def test_racing_notices_hold_the_burst_limit_exactly(harness):
    h = harness
    _mtls_world(h, burst_per_minute=10)
    client, workers = _workers()
    try:
        answers = _race(h, workers, 24)
        assert answers.count(413) == 10 and answers.count(429) == 14, answers
        assert h.credential(MTLS).suspended_at is None
        # One rate-limited item of the day, every 429 counted on it: no
        # racing raiser inserted a second or merged its count over another's.
        items = h.items("integration:rate_limited:acme-sec:2026-11-23")
        assert len(items) == 1, items
        assert items[0].occurrence_count == 14 and items[0].evidence["limits"] == {"burst": 14}
    finally:
        client.flushdb()
        abuse._burst_limiters.clear()
        abuse._counters.clear()
        h.install_limiter()
