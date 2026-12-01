# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane's rate limiter (`app/middleware/rate_limit.py`).

Held for both stores: Redis (when `TEST_REDIS_URL` names a throwaway Redis;
the database index is flushed) and the per-process fall-back. Each case:

  * a limit of N lets exactly N requests through, then refuses with a wait;
  * the decision is atomic: N threads racing for the last slots of one key
    get exactly the slots there are;
  * a request refused by one of its keys charges none of them;
  * a key is a hash, never the name it is made of;
  * the refusal is the coded 429 with `Retry-After`;
  * Redis going away falls back to the per-process store, not open.
"""

from __future__ import annotations

import os
import threading

import pytest

from app.core.refusal import detail_problems
from app.middleware import rate_limit
from app.middleware.rate_limit import ACCOUNT, IP, TENANT, Limit, Policy, RateLimited, RateLimiter

REDIS_URL = os.environ.get("TEST_REDIS_URL")

POLICIES = {
    "three": Policy("three", (Limit(IP, 3, 60),), "three a minute"),
    "pair": Policy("pair", (Limit(IP, 5, 60), Limit(TENANT, 2, 60)), "five an address, two a tenant"),
    "many": Policy("many", (Limit(ACCOUNT, 50, 60),), "fifty a minute"),
}


def _redis_limiter():
    import redis

    client = redis.Redis.from_url(REDIS_URL)
    client.flushdb()
    return RateLimiter(client, POLICIES), client


@pytest.fixture(params=["local", "redis"])
def limiter(request):
    if request.param == "local":
        yield RateLimiter(None, POLICIES)
        return
    if not REDIS_URL:
        pytest.skip("TEST_REDIS_URL is not set")
    limiter, client = _redis_limiter()
    yield limiter
    client.flushdb()


def test_n_requests_pass_then_the_next_waits(limiter):
    for _ in range(3):
        assert limiter.check("three", {IP: "198.51.100.7"}).allowed
    refused = limiter.check("three", {IP: "198.51.100.7"})
    assert not refused.allowed
    # One slot comes back every 20 seconds.
    assert 15 <= refused.retry_after_seconds <= 20
    # Another address has its own key.
    assert limiter.check("three", {IP: "198.51.100.8"}).allowed


def test_racing_threads_get_exactly_the_slots_there_are(limiter):
    passed = []
    lock = threading.Lock()
    barrier = threading.Barrier(20)

    def hit():
        barrier.wait()
        for _ in range(5):
            if limiter.check("many", {ACCOUNT: "acct"}).allowed:
                with lock:
                    passed.append(1)

    threads = [threading.Thread(target=hit) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(passed) == 50


def test_a_request_refused_by_one_key_charges_none(limiter):
    # The tenant allows two; the address five. The third request is refused
    # by the tenant, and the address is not charged for it.
    for _ in range(2):
        assert limiter.check("pair", {IP: "a", TENANT: "t"}).allowed
    for _ in range(5):
        assert not limiter.check("pair", {IP: "a", TENANT: "t"}).allowed
    # The address has used two of its five: three more in another tenant pass.
    for _ in range(2):
        assert limiter.check("pair", {IP: "a", TENANT: "u"}).allowed
    assert limiter.check("pair", {IP: "a", TENANT: "v"}).allowed
    assert not limiter.check("pair", {IP: "a", TENANT: "w"}).allowed


def test_a_missing_scope_value_is_not_charged(limiter):
    for _ in range(10):
        assert limiter.check("pair", {IP: None, TENANT: None}).allowed


def test_keys_are_hashes_not_names():
    key = rate_limit.scope_key("admin_sign_in", ACCOUNT, "alice@example.com")
    assert "alice" not in key and "example" not in key
    assert key.startswith("brutor:cp:rl:admin_sign_in:account:")


@pytest.mark.skipif(not REDIS_URL, reason="TEST_REDIS_URL is not set")
def test_redis_holds_only_hashed_keys_that_expire():
    limiter, client = _redis_limiter()
    limiter.check("three", {IP: "203.0.113.9"})
    keys = client.keys("*")
    assert len(keys) == 1 and b"203.0.113.9" not in keys[0]
    assert 0 < client.pttl(keys[0]) <= 60_000
    client.flushdb()


def test_redis_away_falls_back_to_this_process_not_open():
    class Broken:
        def register_script(self, _):
            def run(**_kwargs):
                raise ConnectionError("down")

            return run

    limiter = RateLimiter(Broken(), POLICIES)
    results = [limiter.check("three", {IP: "x"}).allowed for _ in range(4)]
    assert results == [True, True, True, False]


def test_the_refusal_is_the_coded_429_with_retry_after():
    refusal = RateLimited(rate_limit.Decision(False, 2500), "three")
    assert refusal.status_code == 429
    assert refusal.headers == {"Retry-After": "3"}
    assert refusal.detail["code"] == "rate_limited"
    assert refusal.detail["retry_after_seconds"] == 3
    assert detail_problems(refusal.detail) == []


def test_every_policy_is_well_formed():
    for name, policy in rate_limit.POLICIES.items():
        assert policy.name == name and policy.limits and policy.description
